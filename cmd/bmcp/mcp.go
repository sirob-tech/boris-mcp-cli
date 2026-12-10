package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

type mcpClient struct {
	httpClient httpDoer
	url        string
	region     string
	service    string
	creds      aws.Credentials
	// bearer is the OAuth access token; set, it replaces SigV4 entirely.
	bearer string
	// login is the command a rejected bearer token's hint names.
	login string
	// gatewayID and gatewayRegion feed the STS proof; empty sends none.
	gatewayID     string
	gatewayRegion string
	sessionID     string
	verbose       bool
	stderr        io.Writer
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc,omitempty"`
	ID      any             `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int             `json:"code,omitempty"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

var errUpstream = errors.New("upstream tool failure")

// sameServer reports whether two configured URLs address the same MCP endpoint,
// ignoring differences that cannot change which server answers: a trailing
// slash, and the case of the scheme and host. Anything it cannot parse falls
// back to exact comparison.
//
// This is deliberately narrow. It exists so the empty-catalog guard is not
// disarmed by a cosmetic spelling, not to decide cache validity in general —
// cacheForCatalog still treats any string difference as a reason to re-sync,
// which costs a round trip and never loses data.
func sameServer(a, b string) bool {
	if a == b {
		return true
	}
	ua, erra := url.Parse(a)
	ub, errb := url.Parse(b)
	if erra != nil || errb != nil {
		return false
	}
	norm := func(u *url.URL) string {
		scheme := strings.ToLower(u.Scheme)
		host := strings.ToLower(u.Hostname())
		// Brackets come back for IPv6: Hostname() strips them, and without them
		// `[::1]:8787` and a host literally named `::1` would collide.
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		// A default port spelled out is the same origin as one left off, and this
		// is the direction that matters: a false negative here disarms the guard
		// and destroys the catalog, where a false positive only preserves it.
		if port := u.Port(); port != "" && !(scheme == "https" && port == "443") && !(scheme == "http" && port == "80") {
			host += ":" + port
		}
		// EscapedPath, not Path: Path is percent-decoded, so `/a%2Fb` and `/a/b`
		// would compare equal despite being different request targets.
		//
		// TrimRight, not TrimSuffix: `/mcp//` has to collapse to `/mcp` too, or the
		// guard is disarmed by one extra keystroke.
		return scheme + "://" + host + strings.TrimRight(u.EscapedPath(), "/") + "?" + u.RawQuery
	}
	return norm(ua) == norm(ub)
}

func pluralize(n int, word string) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

// errEmptyCatalog reports a tools/list that succeeded at the transport level and
// returned nothing, while a non-empty cache already existed. It is a refusal to
// write, not a transport failure: the cache on disk is untouched and still the
// last known-good catalog, which is why cacheForCatalog can serve from it.
// The wording is deliberately about refusing the write rather than about
// keeping a usable cache: on the unreadable-cache branch below there is nothing
// left to serve from, and cacheForCatalog will not pretend otherwise.
var errEmptyCatalog = errors.New("the server returned no tools; refusing to overwrite the existing catalog")

// existingCatalogDetail describes the catalog an empty tools/list would destroy,
// or "" when there is nothing worth protecting and the empty result may be
// written as the truth.
//
// The precondition is "no prior catalog", not "I could read a prior catalog".
// Those came apart when the cache was unparseable: readCache failed, the guard
// read that as a first sync, and an empty catalog was written over a file that
// had held the real one. Any tools.json with bytes in it is treated as a
// catalog, so a damaged one fails closed.
//
// A damaged file cannot say which server it came from, so the URL check below
// cannot run and a `--url`/BMCP_URL override pointed at a genuinely empty server
// is refused too. Deleting the file clears it, which is what the caller's error
// says to do. (`bmcp init --url <other>` cannot reach this at all: cmdInit
// already removes tools.json when the URL changes.)
func existingCatalogDetail(path, url string) string {
	old, err := readCache(path)
	if err == nil {
		if len(old.Tools) == 0 {
			return ""
		}
		// A cache from a different server is not a catalog worth protecting:
		// after `bmcp init --url <other>` an empty result from the new server is
		// the truth about it. Compared normalized because this check fails
		// *open* — a cosmetic difference that still addresses the same server,
		// such as a trailing slash from `--url`, would otherwise disarm the
		// guard and destroy the catalog it exists to protect.
		if !sameServer(old.URL, url) {
			return ""
		}
		return fmt.Sprintf("%d %s, synced %s", len(old.Tools), pluralize(len(old.Tools), "tool"),
			old.LastSync.UTC().Format(time.RFC3339))
	}
	// Size is deliberately not considered. A zero-byte tools.json is not an
	// empty catalog, it is the signature of an in-place write killed after
	// O_TRUNC and before its first byte — exactly what the old writer could
	// leave, and exactly the machine that most needs the guard when it upgrades.
	if _, statErr := os.Stat(path); statErr == nil {
		return "existing cache is unreadable, so its contents cannot be ruled out"
	}
	return ""
}

type authError struct{ error }

// Unwrap lets errorName find the typed cause, store_locked or
// sso_login_in_progress, underneath.
func (e authError) Unwrap() error { return e.error }

func isAuthErr(err error) bool {
	var ae authError
	return errors.As(err, &ae)
}

// httpStatusError carries the gateway's status code alongside the body it sent,
// so callers can ask what the server actually said rather than matching on the
// message text.
//
// The distinction it exists to draw is between "bmcp never produced a signed
// request" — which is authError, decided entirely on this side — and "bmcp
// signed a request and the gateway refused the identity in it". Only the server
// can answer the second, and before this type the answer arrived as prose and
// was indistinguishable from a 500 or a routing error.
//
// Deliberately not wrapped in authError. isAuthErr means "credentials never
// produced a signed request", a pre-request invariant that awsauth.go's
// remedies depend on; a 401 is the opposite case, and overloading the predicate
// would send both down paths written for one of them.
type httpStatusError struct {
	status int
	body   string
	// bearer marks a request that carried an OAuth access token, not SigV4.
	bearer bool
	// login is the sign-in command for a rejected bearer token, carrying the
	// --url and --auth that chose the gateway; empty means plain `bmcp login`.
	login string
}

// The 401 hint rides on Error() rather than on doctor's row, so every path that
// surfaces the error carries it: `bmcp <tool>`, `bmcp sync`, `bmcp serve` and
// the failure document, not only the one command that classifies statuses.
//
// 401 alone. This gateway answers 401 for every credential failure measured
// against it — an invalid signature and a wrong signing region both — and 400
// for an unknown route, so 401 is the whole of the credential case. 403 is
// excluded on purpose: nothing observed produces one, so a 403 arriving here
// would have come from an interposed WAF or proxy, where naming the gateway and
// the operator's credentials would be a misdiagnosis.
func (e *httpStatusError) Error() string {
	msg := fmt.Sprintf("remote MCP HTTP %d: %s", e.status, e.body)
	switch {
	case e.rejectedCredentials() && e.bearer:
		login := e.login
		if login == "" {
			login = "bmcp login"
		}
		msg += " (the BORIS gateway rejected the OAuth access token; if the sign-in was revoked, run: " + login + ")"
	case e.rejectedCredentials():
		msg += " (the BORIS gateway rejected the signed request, so the credentials it was signed with are not valid for it)"
	}
	return msg
}

// rejectedCredentials is the single home for the status decision the comment
// above argues. Error() and the doctor classifier both ask it, so a later
// change of mind about which statuses count cannot move the prose hint and the
// `auth` row apart.
func (e *httpStatusError) rejectedCredentials() bool {
	return e.status == http.StatusUnauthorized
}

func isGatewayAuthRejection(err error) bool {
	var status *httpStatusError
	return errors.As(err, &status) && status.rejectedCredentials()
}

// isCredentialFailure is the union every caller means by "this failed on the
// credentials": bmcp never produced a signed request, or the gateway refused
// the one it did. The error name and the exit code are both derived from it, so
// a machine document cannot say auth_failure while exiting with the code for
// something else.
func isCredentialFailure(err error) bool {
	return isAuthErr(err) || isGatewayAuthRejection(err)
}

func errorName(err error) string {
	// Ahead of auth_failure, which they also are: each names a different next
	// step — approve the store, wait for the other login — than `bmcp login`.
	var locked *storeLockedError
	if errors.As(err, &locked) {
		return errNameStoreLocked
	}
	var busy *ssoLoginInProgressError
	if errors.As(err, &busy) {
		return errNameLoginInProgress
	}
	if isCredentialFailure(err) {
		return "auth_failure"
	}
	if errors.Is(err, errUpstream) {
		return "upstream_tool_failure"
	}
	if errors.Is(err, errEmptyCatalog) {
		return "empty_catalog"
	}
	return "failure"
}

func (a *app) syncTools(ctx context.Context, cfg effectiveConfig) (*toolCache, error) {
	ctx, cancel := context.WithTimeout(ctx, cfg.SyncTimeout)
	defer cancel()
	ctx, issued := withSSOIssuedSlot(ctx)
	fmt.Fprintln(a.prose(), "Syncing tools...")
	client, err := a.newMCPClient(ctx, cfg, cfg.SyncTimeout)
	if err != nil {
		return nil, err
	}
	server, err := client.initialize(ctx)
	if err != nil {
		return nil, a.afterGatewayRejection(issued, err)
	}
	tools, err := client.listTools(ctx)
	if err != nil {
		return nil, a.afterGatewayRejection(issued, err)
	}
	for i := range tools {
		tools[i].SchemaHash = schemaHash(tools[i].InputSchema)
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	// A tools/list that succeeds and returns nothing — a partial upstream outage,
	// a gateway misconfiguration, an auth scope resolving to no tools — must not
	// replace a good catalog with an empty one stamped LastSync: now. That write
	// is unrecoverable without the server coming back, and it propagates: `sync`
	// then rewrites every installed instruction file with the "no tools
	// available" placeholder, spending a backup generation each time it runs.
	//
	// Only a catalog that already had tools is protected. A first sync against a
	// genuinely empty server still writes, because there is nothing to lose.
	//
	// Leaving the cache untouched also leaves LastSync stale, so the next command
	// retries rather than waiting out the TTL — one round trip per command during
	// the outage, and recovery the moment upstream returns.
	//
	// existingCatalogDetail decides what counts as a catalog worth protecting.
	if len(tools) == 0 {
		if detail := existingCatalogDetail(cfg.ToolsPath, cfg.URL); detail != "" {
			return nil, fmt.Errorf("%w (%s).\nIf the catalog really is empty now, delete %s and sync again",
				errEmptyCatalog, detail, cfg.ToolsPath)
		}
	}
	cache := &toolCache{Version: 1, URL: cfg.URL, LastSync: a.now().UTC(), Server: server, Tools: tools}
	if err := writeCache(cfg.ToolsPath, cache); err != nil {
		return nil, err
	}
	return cache, nil
}

func (a *app) callTool(ctx context.Context, cfg effectiveConfig, name string, input map[string]any) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, cfg.CallTimeout)
	defer cancel()
	ctx, issued := withSSOIssuedSlot(ctx)
	client, err := a.newMCPClient(ctx, cfg, cfg.CallTimeout)
	if err != nil {
		return nil, err
	}
	if _, err := client.initialize(ctx); err != nil {
		return nil, a.afterGatewayRejection(issued, err)
	}
	result, err := client.callTool(ctx, name, input)
	return result, a.afterGatewayRejection(issued, err)
}

// afterGatewayRejection evicts the cached role credentials a rejected request
// was signed with, or the OAuth access token it carried, so the next
// invocation mints or refreshes fresh ones. No replay, the SSO
// token is left alone, and err is returned unchanged with no login remedy: a
// 401 also covers a wrong signing region, which no login repairs.
func (a *app) afterGatewayRejection(issued *ssoIssuedSlot, err error) error {
	if !isGatewayAuthRejection(err) {
		return err
	}
	// Its own budget: the request's context may be what just ran out.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if evictErr := evictRejectedSSOCreds(ctx, issued.take()); evictErr != nil {
		fmt.Fprintf(a.prose(), "bmcp could not drop the cached role credentials the gateway rejected: %v\n", evictErr)
	}
	if evictErr := evictRejectedOAuthToken(ctx, issued.takeOAuth()); evictErr != nil {
		fmt.Fprintf(a.prose(), "bmcp could not drop the OAuth access token the gateway rejected: %v\n", evictErr)
	}
	return err
}

func (a *app) newMCPClient(ctx context.Context, cfg effectiveConfig, timeout time.Duration) (*mcpClient, error) {
	doer := a.httpClient
	if doer == nil {
		doer = &http.Client{Timeout: timeout}
	}
	if cfg.oauth() {
		token, err := a.oauthAccessToken(ctx, cfg)
		if err != nil {
			return nil, err
		}
		name, source, _ := cfg.backend()
		login := oauthLoginCommand(cfg, resolvedBackend{Name: name, FromFlag: source == backendSourceFlag})
		return &mcpClient{httpClient: doer, url: cfg.URL, bearer: token, login: login, verbose: cfg.NonInteractive, stderr: a.stderr}, nil
	}
	// Retrieved once: every request this client sends, and the STS proof each
	// carries, is signed from this one snapshot, so their access keys match.
	creds, sdkRegion, err := a.loadCredentials(ctx, cfg)
	if err != nil {
		return nil, err
	}
	region := firstNonEmpty(cfg.Region, sdkRegion)
	if region == "" {
		return nil, errors.New("AWS region could not be inferred; set --region, BMCP_REGION, or an AWS profile/default region")
	}
	c := &mcpClient{
		httpClient: doer,
		url:        cfg.URL, region: region, service: cfg.Service, creds: creds,
		verbose: cfg.NonInteractive, stderr: a.stderr,
	}
	c.gatewayID, c.gatewayRegion, _ = agentCoreGateway(cfg.URL)
	return c, nil
}

func (c *mcpClient) initialize(ctx context.Context) (serverInfo, error) {
	params := json.RawMessage(fmt.Sprintf(`{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"bmcp","version":%q}}`, version))
	body, err := c.rpc(ctx, jsonRPCRequest{JSONRPC: "2.0", ID: 1, Method: "initialize", Params: params}, true)
	if err != nil {
		return serverInfo{}, err
	}
	var result struct {
		ProtocolVersion string `json:"protocolVersion"`
		ServerInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
		Instructions string `json:"instructions"`
	}
	_ = json.Unmarshal(body, &result)
	// A notification is fire-and-forget and its transport error is ignored — with
	// one exception. A gateway that answers it with 401 has refused these
	// credentials, and discarding that lets the handshake continue to tools/list:
	// a server that then answered normally would produce a wholly successful sync
	// on top of a rejection this client had already been handed, which is the
	// contradiction doctor's classification exists to make unreachable.
	//
	// Only the credential rejection propagates. Every other notification failure
	// stays ignored, because a server is free to answer a notification in ways
	// this client has no business failing on.
	if _, notifyErr := c.rpc(ctx, jsonRPCRequest{JSONRPC: "2.0", Method: "notifications/initialized"}, false); isGatewayAuthRejection(notifyErr) {
		return serverInfo{}, notifyErr
	}
	return serverInfo{Name: result.ServerInfo.Name, ProtocolVersion: result.ProtocolVersion, Instructions: result.Instructions}, nil
}

// maxToolPages bounds the cursor loop below. SyncTimeout already bounds
// wall-clock, but a server that returns a fresh cursor forever would otherwise
// spend all of it accumulating pages.
//
// Set high enough that it is a runaway backstop rather than a catalog limit: a
// server free to choose its own page size is free to choose one, and refusing
// its 51st tool would be this client's bug, not the server's.
const maxToolPages = 1000

// listTools follows tools/list pagination to the end of the catalog.
//
// tools/list is a paginated MCP method: a server may answer with a page plus a
// nextCursor, and a compliant client keeps asking until the cursor is gone.
// BORIS returns everything in one page today, so this is latent — it stops
// being latent the moment the catalog crosses whatever page size the server
// picks, and nothing on the client side would say so. A short catalog is
// written to tools.json stamped LastSync: now, rendered into every installed
// instruction file, and then reads to an agent as "that tool does not exist"
// rather than "the catalog is truncated".
//
// The empty-catalog guard in syncTools does not cover this: it refuses a
// catalog with zero tools, and 1 of 13 is not zero. So anything short of a
// complete catalog has to fail here rather than be returned as the truth.
func (c *mcpClient) listTools(ctx context.Context) ([]tool, error) {
	// Non-nil so a genuinely empty catalog marshals to `"tools": []` rather than
	// `"tools": null` — tools.json is a documented file that people read with jq,
	// and iterating null is an error there.
	tools := []tool{}
	cursor := ""
	for page := 0; page < maxToolPages; page++ {
		req := jsonRPCRequest{JSONRPC: "2.0", ID: 2 + page, Method: "tools/list"}
		if cursor != "" {
			params, err := json.Marshal(map[string]string{"cursor": cursor})
			if err != nil {
				return nil, err
			}
			req.Params = params
		}
		body, err := c.rpc(ctx, req, true)
		if err != nil {
			return nil, err
		}
		// Tools is a pointer so a page that omits it, or sends null, is told
		// apart from one that sends []. Decoding into a plain slice made both
		// look like an empty final page: the accumulated tools from earlier
		// pages were then returned as a complete catalog, and being non-empty
		// they sailed past the empty-catalog guard and overwrote the real one.
		// ListToolsResult requires the array, so anything else is a broken page,
		// not an empty one.
		var result struct {
			Tools *[]struct {
				Name        string          `json:"name"`
				Description string          `json:"description"`
				InputSchema json.RawMessage `json:"inputSchema"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(body, &result); err != nil {
			return nil, err
		}
		if result.Tools == nil {
			return nil, fmt.Errorf("remote MCP returned a tools/list page with no tools array; refusing a possibly truncated catalog of %d %s",
				len(tools), pluralize(len(tools), "tool"))
		}
		for _, t := range *result.Tools {
			tools = append(tools, tool{Name: t.Name, Description: t.Description, InputSchema: nonEmptySchema(t.InputSchema)})
		}
		if result.NextCursor == "" {
			return tools, nil
		}
		// A cursor that does not advance is a server bug that would otherwise
		// look like a slow sync, then stop at the page cap with a misleading
		// error about catalog size.
		if result.NextCursor == cursor {
			return nil, fmt.Errorf("remote MCP repeated the same tools/list cursor; refusing a possibly truncated catalog of %d %s",
				len(tools), pluralize(len(tools), "tool"))
		}
		cursor = result.NextCursor
	}
	return nil, fmt.Errorf("remote MCP returned more than %d pages of tools/list; refusing a possibly truncated catalog of %d %s",
		maxToolPages, len(tools), pluralize(len(tools), "tool"))
}

func (c *mcpClient) callTool(ctx context.Context, name string, input map[string]any) ([]byte, error) {
	params, _ := json.Marshal(map[string]any{"name": name, "arguments": input})
	body, err := c.rpc(ctx, jsonRPCRequest{JSONRPC: "2.0", ID: 3, Method: "tools/call", Params: params}, true)
	if err != nil {
		return nil, err
	}
	var maybe struct {
		IsError bool `json:"isError"`
	}
	if json.Unmarshal(body, &maybe) == nil && maybe.IsError {
		return nil, fmt.Errorf("%w: %s", errUpstream, string(body))
	}
	return body, nil
}

func (c *mcpClient) rpc(ctx context.Context, rpcReq jsonRPCRequest, expectResponse bool) (json.RawMessage, error) {
	body, err := json.Marshal(rpcReq)
	if err != nil {
		return nil, err
	}
	req, err := c.newRequest(ctx, body)
	if err != nil {
		return nil, err
	}
	if err := c.authorize(ctx, req, body); err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		c.sessionID = sid
	}
	respBody, readErr := io.ReadAll(resp.Body)
	// Status before body error, and that order is the point. A 401 whose body
	// arrives truncated — an overstated Content-Length, a connection closed
	// mid-body — used to be reported as "unexpected EOF" with the status thrown
	// away, so a rejection this client had already received was classified as an
	// ordinary transport failure and doctor printed `auth ok` over it. That is
	// the exact pairing this type exists to prevent. What the server said about
	// the request outranks how completely it managed to say it.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body := strings.TrimSpace(string(respBody))
		if readErr != nil {
			// Named rather than swallowed: a truncated body is itself a symptom, and
			// an operator comparing this against a clean 401 should be able to see
			// that the two are not the same event.
			body = strings.TrimSpace(body + " (body could not be read in full: " + readErr.Error() + ")")
		}
		return nil, &httpStatusError{status: resp.StatusCode, body: body, bearer: c.bearer != "", login: c.login}
	}
	if readErr != nil {
		return nil, readErr
	}
	if !expectResponse {
		return nil, nil
	}
	payload := normalizeMCPResponse(resp.Header.Get("Content-Type"), respBody)
	var rpcResp jsonRPCResponse
	if err := json.Unmarshal(payload, &rpcResp); err != nil {
		return nil, fmt.Errorf("invalid MCP response: %w", err)
	}
	// The response has to be the answer to the request that was just sent. This
	// was academic while every session issued one request per id; paging makes a
	// session send several, so a server that echoes a stale id would have its
	// earlier page counted twice and the catalog silently reshaped.
	if id, ok := rpcResp.ID.(float64); ok && int(id) != rpcReq.ID {
		return nil, fmt.Errorf("remote MCP answered request %d with a response for %d", rpcReq.ID, int(id))
	}
	if rpcResp.Error != nil {
		return nil, fmt.Errorf("MCP error %d: %s", rpcResp.Error.Code, rpcResp.Error.Message)
	}
	return rpcResp.Result, nil
}

// authorize adds the bearer token, or the STS proof and then the SigV4
// signature. The proof goes first so the outer signature covers it too.
func (c *mcpClient) authorize(ctx context.Context, req *http.Request, body []byte) error {
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
		return nil
	}
	now := time.Now().UTC()
	if c.gatewayID != "" {
		proof, err := stsProof(ctx, c.creds, c.gatewayID, c.gatewayRegion, now)
		if err != nil {
			return authError{err}
		}
		req.Header.Set(stsProofHeader, proof)
	}
	sum := sha256.Sum256(body)
	if err := v4.NewSigner().SignHTTP(ctx, c.creds, req, hex.EncodeToString(sum[:]), c.service, c.region, now); err != nil {
		return authError{err}
	}
	return nil
}

func (c *mcpClient) newRequest(ctx context.Context, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	if c.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", c.sessionID)
	}
	return req, nil
}

func normalizeMCPResponse(contentType string, body []byte) []byte {
	if !strings.Contains(strings.ToLower(contentType), "text/event-stream") {
		return body
	}
	var last []byte
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "data:") {
			last = []byte(strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	if len(last) == 0 {
		return body
	}
	return last
}

// toolPayload peels the MCP text envelope, then the server's own wrapper:
// {"result": <payload>}, or {"error": "<message>", ...} which the server does not
// mark isError, so it becomes errUpstream here.
func toolPayload(raw []byte) ([]byte, error) {
	text := unwrapMCPTextEnvelope(raw)
	var doc map[string]json.RawMessage
	if json.Unmarshal(text, &doc) != nil {
		return text, nil
	}
	// A result field among other keys belongs to the payload, not the wrapper.
	if inner, ok := doc["result"]; ok && len(doc) == 1 {
		return inner, nil
	}
	var message string
	if _, wrapped := doc["result"]; !wrapped && json.Unmarshal(doc["error"], &message) == nil && message != "" {
		return nil, fmt.Errorf("%w: %s", errUpstream, text)
	}
	return text, nil
}

func unwrapMCPTextEnvelope(raw []byte) []byte {
	var envelope struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return raw
	}
	for _, item := range envelope.Content {
		if item.Type == "text" && item.Text != "" {
			return []byte(item.Text)
		}
	}
	return raw
}
