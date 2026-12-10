package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// OAuth sign-in for gateways that take a bearer token instead of SigV4. The
// client registers through a Client ID Metadata Document: its client id is the
// URL of that document, which declares the loopback redirect below.
const (
	oauthClientID     = "https://bmcp.mcp.getboris.dev/client-metadata.json"
	oauthCallbackPath = "/callback"
	// oauthAccessMargin is the least life an access token needs to be sent.
	oauthAccessMargin = time.Minute
	// oauthLoginValidWindow is how much life lets `bmcp login` do nothing.
	oauthLoginValidWindow = 5 * time.Minute
	// oauthMaxBody caps every metadata and token response read.
	oauthMaxBody = 1 << 20
)

// oauthCallbackAddr is fixed because the client metadata document lists the
// exact redirect URI; tests point it elsewhere. oauthCallbackTimeout bounds
// how long the loopback listener stays open.
var (
	oauthCallbackAddr    = "127.0.0.1:8789"
	oauthCallbackTimeout = 5 * time.Minute
)

func oauthRedirectURI() string { return "http://" + oauthCallbackAddr + oauthCallbackPath }

// oauthDiscovery is what the gateway and its authorization server published:
// RFC 9728 protected-resource metadata, then RFC 8414 server metadata. URL is
// the configured gateway URL it was discovered from.
type oauthDiscovery struct {
	URL                   string   `json:"url"`
	Resource              string   `json:"resource,omitempty"`
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorizationEndpoint"`
	TokenEndpoint         string   `json:"tokenEndpoint"`
	Scopes                []string `json:"scopes,omitempty"`
}

// storeKey includes the configured URL, so a token is only sent to the URL it
// was obtained for, even where two URLs share an issuer and resource.
func (d oauthDiscovery) storeKey() string {
	return oauthStoreKey(d.Issuer, oauthClientID, d.Resource, d.URL)
}

// checkResource is RFC 9728 section 3.3: the protected resource metadata must
// name a resource on the configured URL's origin. Otherwise any URL could
// point at a real gateway's metadata and be handed that gateway's token.
func checkResource(gatewayURL, resource string) error {
	if resource == "" {
		return fmt.Errorf("the protected resource metadata for %s names no resource", sanitizeURL(gatewayURL))
	}
	if o := urlOrigin(resource); o == "" || o != urlOrigin(gatewayURL) {
		return fmt.Errorf("the protected resource metadata names resource %s, which is not on the origin of the configured URL %s; bmcp refuses it so a token never reaches another gateway", sanitizeURL(resource), sanitizeURL(gatewayURL))
	}
	return nil
}

// urlOrigin is scheme://host:port, lowercased and with the default port
// spelled out; "" when raw is not an absolute URL.
func urlOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme, port := strings.ToLower(u.Scheme), u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port
}

// gatewayProbe is what an unsigned request to the gateway got back.
type gatewayProbe struct {
	Status          int
	WWWAuthenticate string
	ErrorType       string
}

// probeGateway sends one unsigned MCP initialize. Both kinds of gateway refuse
// it with 401, and the headers on that refusal say which kind it is.
func (a *app) probeGateway(ctx context.Context, gatewayURL string) (gatewayProbe, error) {
	body := []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"bmcp","version":%q}}}`, version))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, gatewayURL, bytes.NewReader(body))
	if err != nil {
		return gatewayProbe{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	resp, err := a.oauthHTTP().Do(req)
	if err != nil {
		return gatewayProbe{}, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, oauthMaxBody))
	return gatewayProbe{
		Status:          resp.StatusCode,
		WWWAuthenticate: strings.Join(resp.Header.Values("WWW-Authenticate"), ", "),
		ErrorType:       resp.Header.Get("X-Amzn-ErrorType"),
	}, nil
}

// classify names the auth mode a probe shows, or "" when it shows neither.
func (p gatewayProbe) classify() string {
	if p.Status != http.StatusUnauthorized {
		return ""
	}
	if metadata, _ := challengeParams(p.WWWAuthenticate); metadata != "" {
		return authOAuth
	}
	// API Gateway style: the type, optionally followed by ":" and a link.
	if t, _, _ := strings.Cut(p.ErrorType, ":"); strings.TrimSpace(t) == "MissingAuthenticationTokenException" {
		return authSigV4
	}
	return ""
}

func (p gatewayProbe) describe() string {
	if p.Status == 0 {
		return "no answer"
	}
	return fmt.Sprintf("HTTP %d without a WWW-Authenticate resource_metadata or a MissingAuthenticationTokenException", p.Status)
}

var (
	resourceMetadataParam = regexp.MustCompile(`(?i)(?:^|[\s,])resource_metadata\s*=\s*(?:"([^"]*)"|([^\s,]+))`)
	scopeParam            = regexp.MustCompile(`(?i)(?:^|[\s,])scope\s*=\s*(?:"([^"]*)"|([^\s,]+))`)
)

// challengeParams reads resource_metadata and scope from a Bearer challenge.
func challengeParams(header string) (metadata, scope string) {
	pick := func(re *regexp.Regexp) string {
		if m := re.FindStringSubmatch(header); m != nil {
			return firstNonEmpty(m[1], m[2])
		}
		return ""
	}
	return pick(resourceMetadataParam), pick(scopeParam)
}

// oauthEndpointAllowed admits https, and plain http only on loopback, the
// same rule the gateway URL itself follows.
func oauthEndpointAllowed(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%q is not an absolute URL", raw)
	}
	if u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")) {
		return nil
	}
	return fmt.Errorf("%q is not https", raw)
}

// oauthHTTP never follows a redirect: a 307 or 308 would re-send a code,
// verifier or refresh token to wherever it points, plain http included.
func (a *app) oauthHTTP() httpDoer {
	c := &http.Client{Timeout: 30 * time.Second}
	switch hc := a.httpClient.(type) {
	case nil:
	case *http.Client:
		cp := *hc
		c = &cp
	default:
		return hc // a test double, which follows nothing
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func (a *app) getJSON(ctx context.Context, raw string, v any) error {
	if err := oauthEndpointAllowed(raw); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := a.oauthHTTP().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, oauthMaxBody))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: HTTP %d", raw, resp.StatusCode)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("GET %s: not JSON: %w", raw, err)
	}
	return nil
}

// discoverOAuth follows the gateway's 401 to its authorization server.
func (a *app) discoverOAuth(ctx context.Context, gatewayURL string) (oauthDiscovery, error) {
	probe, err := a.probeGateway(ctx, gatewayURL)
	if err != nil {
		return oauthDiscovery{}, err
	}
	metadataURL, challengeScope := challengeParams(probe.WWWAuthenticate)
	if probe.Status != http.StatusUnauthorized || metadataURL == "" {
		return oauthDiscovery{}, fmt.Errorf("the gateway did not answer an unsigned request with an OAuth challenge (%s); if it takes AWS SigV4, set auth = \"sigv4\" or pass --auth sigv4", probe.describe())
	}
	var prm struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		ScopesSupported      []string `json:"scopes_supported"`
	}
	if err := a.getJSON(ctx, metadataURL, &prm); err != nil {
		return oauthDiscovery{}, fmt.Errorf("protected resource metadata: %w", err)
	}
	if err := checkResource(gatewayURL, prm.Resource); err != nil {
		return oauthDiscovery{}, err
	}
	if len(prm.AuthorizationServers) == 0 {
		return oauthDiscovery{}, fmt.Errorf("protected resource metadata at %s names no authorization server", metadataURL)
	}
	as, err := a.authorizationServerMetadata(ctx, prm.AuthorizationServers[0])
	if err != nil {
		return oauthDiscovery{}, err
	}
	d := oauthDiscovery{URL: gatewayURL, Resource: prm.Resource, Issuer: as.Issuer,
		AuthorizationEndpoint: as.AuthorizationEndpoint, TokenEndpoint: as.TokenEndpoint}
	// The challenge's scope is the server's current ask (MCP 2025-11-25),
	// ahead of everything it could support.
	if challengeScope != "" {
		d.Scopes = strings.Fields(challengeScope)
	} else {
		d.Scopes = prm.ScopesSupported
	}
	return d, nil
}

type authServerMetadata struct {
	Issuer                        string   `json:"issuer"`
	AuthorizationEndpoint         string   `json:"authorization_endpoint"`
	TokenEndpoint                 string   `json:"token_endpoint"`
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported"`
}

// authorizationServerMetadata tries RFC 8414's well-known URL, then the OpenID
// Connect ones, in the order the MCP authorization spec lists them.
func (a *app) authorizationServerMetadata(ctx context.Context, issuer string) (authServerMetadata, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return authServerMetadata{}, fmt.Errorf("authorization server %q is not an absolute URL", issuer)
	}
	path := strings.TrimRight(u.EscapedPath(), "/")
	origin := u.Scheme + "://" + u.Host
	candidates := []string{origin + "/.well-known/oauth-authorization-server" + path}
	if path != "" {
		candidates = append(candidates, origin+"/.well-known/openid-configuration"+path)
	}
	candidates = append(candidates, origin+path+"/.well-known/openid-configuration")
	var errs []error
	for _, c := range candidates {
		var m authServerMetadata
		if err := a.getJSON(ctx, c, &m); err != nil {
			errs = append(errs, err)
			continue
		}
		// RFC 8414 section 3.3: metadata naming another issuer is not this one's.
		if strings.TrimRight(m.Issuer, "/") != strings.TrimRight(issuer, "/") {
			return authServerMetadata{}, fmt.Errorf("authorization server metadata at %s names issuer %q, not %q", c, m.Issuer, issuer)
		}
		if m.AuthorizationEndpoint == "" || m.TokenEndpoint == "" {
			return authServerMetadata{}, fmt.Errorf("authorization server metadata at %s lacks an authorization or token endpoint", c)
		}
		for _, e := range []string{m.AuthorizationEndpoint, m.TokenEndpoint} {
			if err := oauthEndpointAllowed(e); err != nil {
				return authServerMetadata{}, fmt.Errorf("authorization server metadata at %s: %w", c, err)
			}
		}
		if len(m.CodeChallengeMethodsSupported) > 0 && !slices.Contains(m.CodeChallengeMethodsSupported, "S256") {
			return authServerMetadata{}, fmt.Errorf("authorization server %s does not support S256 PKCE", issuer)
		}
		return m, nil
	}
	return authServerMetadata{}, fmt.Errorf("no authorization server metadata for %s: %w", issuer, errors.Join(errs...))
}

// The discovery cache spares every call three round trips. It holds public
// metadata only; tokens stay in the credential store.
func oauthDiscoveryPath(cfg effectiveConfig) string { return filepath.Join(cfg.Home, "oauth.json") }

func readDiscoveryCache(cfg effectiveConfig) map[string]oauthDiscovery {
	m := map[string]oauthDiscovery{}
	if b, err := os.ReadFile(oauthDiscoveryPath(cfg)); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func writeDiscoveryCache(cfg effectiveConfig, m map[string]oauthDiscovery) error {
	if len(m) == 0 {
		return removeIfExists(oauthDiscoveryPath(cfg))
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.Home, 0o700); err != nil {
		return err
	}
	return writeFileAtomic(oauthDiscoveryPath(cfg), b, 0o600)
}

// cachedDiscovery is the cached discovery for cfg.URL, held to the same
// resource check as a fresh one, so an entry from an older bmcp or an edited
// file cannot bypass it.
func cachedDiscovery(cfg effectiveConfig) (oauthDiscovery, bool) {
	d, ok := readDiscoveryCache(cfg)[cfg.URL]
	if !ok || d.URL != cfg.URL || d.Issuer == "" || d.TokenEndpoint == "" || checkResource(cfg.URL, d.Resource) != nil {
		return oauthDiscovery{}, false
	}
	return d, true
}

// oauthDiscoveryFor returns the cached discovery for cfg.URL, or runs it when
// fresh is set or nothing usable is cached.
func (a *app) oauthDiscoveryFor(ctx context.Context, cfg effectiveConfig, fresh bool) (oauthDiscovery, error) {
	if d, ok := cachedDiscovery(cfg); ok && !fresh {
		return d, nil
	}
	d, err := a.discoverOAuth(ctx, cfg.URL)
	if err != nil {
		return d, err
	}
	cache := readDiscoveryCache(cfg)
	cache[cfg.URL] = d
	if err := writeDiscoveryCache(cfg, cache); err != nil {
		a.warn("bmcp could not save the OAuth discovery for %s (%v); it is rediscovered next time", sanitizeURL(cfg.URL), err)
	}
	return d, nil
}

// pkcePair is an RFC 7636 verifier and its S256 challenge.
type pkcePair struct{ verifier, challenge string }

func newPKCE() (pkcePair, error) {
	v, err := randomURLSafe(32)
	if err != nil {
		return pkcePair{}, err
	}
	sum := sha256.Sum256([]byte(v))
	return pkcePair{verifier: v, challenge: base64.RawURLEncoding.EncodeToString(sum[:])}, nil
}

// authorizeURL keeps any query the endpoint already carries.
func (d oauthDiscovery) authorizeURL(state, challenge string) (string, error) {
	u, err := url.Parse(d.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", oauthClientID)
	q.Set("redirect_uri", oauthRedirectURI())
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	if len(d.Scopes) > 0 {
		q.Set("scope", strings.Join(d.Scopes, " "))
	}
	// RFC 8707: binds the token to this gateway when the metadata names it.
	if d.Resource != "" {
		q.Set("resource", d.Resource)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// oauthTokenError is a token endpoint refusal: status and error code only,
// since descriptions are free text and requests carry codes and tokens.
type oauthTokenError struct {
	Status int
	Code   string
}

func (e *oauthTokenError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("the token endpoint answered HTTP %d", e.Status)
	}
	return fmt.Sprintf("the token endpoint refused the request: %s (HTTP %d)", e.Code, e.Status)
}

// rejected is a grant that will never work again, as opposed to an outage.
func (e *oauthTokenError) rejected() bool {
	switch e.Code {
	case "invalid_grant", "invalid_client", "unauthorized_client":
		return true
	}
	return false
}

type oauthTokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

func (a *app) tokenRequest(ctx context.Context, endpoint string, form url.Values) (oauthTokenResponse, error) {
	if err := oauthEndpointAllowed(endpoint); err != nil {
		return oauthTokenResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return oauthTokenResponse{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := a.oauthHTTP().Do(req)
	if err != nil {
		return oauthTokenResponse{}, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, oauthMaxBody))
	if err != nil {
		return oauthTokenResponse{}, err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		return oauthTokenResponse{}, &oauthTokenError{Status: resp.StatusCode, Code: oauthErrorCode(e.Error)}
	}
	var out oauthTokenResponse
	if err := json.Unmarshal(b, &out); err != nil {
		return out, fmt.Errorf("the token endpoint returned a response that is not JSON")
	}
	if out.AccessToken == "" {
		return out, errors.New("the token endpoint returned no access token")
	}
	if out.TokenType != "" && !strings.EqualFold(out.TokenType, "bearer") {
		return out, fmt.Errorf("the token endpoint returned a %q token, not a bearer token", oauthErrorCode(out.TokenType))
	}
	return out, nil
}

func (a *app) oauthRecord(d oauthDiscovery, out oauthTokenResponse) oauthTokenRecord {
	rec := oauthTokenRecord{Issuer: d.Issuer, ClientID: oauthClientID, Resource: d.Resource, TokenEndpoint: d.TokenEndpoint,
		AccessToken: out.AccessToken, TokenType: out.TokenType, RefreshToken: out.RefreshToken, Scope: out.Scope}
	rec.ExpiresAt = expiresAt(a.now(), out.ExpiresIn)
	return rec
}

// expiresAt is when a token issued at now with expires_in secs lapses; zero
// when the server named no lifetime.
func expiresAt(now time.Time, secs int64) time.Time {
	if secs <= 0 {
		return time.Time{}
	}
	return now.Add(time.Duration(secs) * time.Second).UTC()
}

// oauthBrowserSignIn is the authorization code flow with S256 PKCE. The
// listener is bound before the browser opens and lives at most
// oauthCallbackTimeout.
func (a *app) oauthBrowserSignIn(ctx context.Context, d oauthDiscovery) (oauthTokenRecord, error) {
	pkce, err := newPKCE()
	if err != nil {
		return oauthTokenRecord{}, err
	}
	srv, err := newLoopbackCallbackServer(ctx, oauthCallbackAddr, oauthCallbackPath, "BORIS sign-in")
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			return oauthTokenRecord{}, fmt.Errorf("%s is already in use, and the sign-in needs it for the browser to return to bmcp; stop whatever is listening there (another bmcp login?) and try again", oauthCallbackAddr)
		}
		return oauthTokenRecord{}, err
	}
	defer srv.shutdown()
	authorize, err := d.authorizeURL(srv.state, pkce.challenge)
	if err != nil {
		return oauthTokenRecord{}, err
	}
	fmt.Fprintf(a.stderr, "Sign in to BORIS in your browser. If it does not open, visit:\n%s\n", authorize)
	_ = a.openURLFunc()(authorize)

	wait, cancel := context.WithTimeout(ctx, oauthCallbackTimeout)
	defer cancel()
	var res ssoCallbackResult
	select {
	case res = <-srv.results:
	case <-wait.Done():
		return oauthTokenRecord{}, fmt.Errorf("the browser sign-in was not completed in time: %w", wait.Err())
	}
	srv.shutdown()
	if res.err != nil {
		return oauthTokenRecord{}, res.err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {res.code},
		"redirect_uri":  {oauthRedirectURI()},
		"client_id":     {oauthClientID},
		"code_verifier": {pkce.verifier},
	}
	if d.Resource != "" {
		form.Set("resource", d.Resource)
	}
	out, err := a.tokenRequest(ctx, d.TokenEndpoint, form)
	if err != nil {
		return oauthTokenRecord{}, err
	}
	return a.oauthRecord(d, out), nil
}

func oauthUsable(rec oauthTokenRecord, now time.Time, margin time.Duration) bool {
	return rec.AccessToken != "" && rec.ExpiresAt.After(now.Add(margin))
}

var errOAuthTokenGone = errors.New("the OAuth token is no longer in the credential store")

// oauthRefreshError is a refresh that produced no token; rejected means the
// refresh token is dead and only a new sign-in helps.
type oauthRefreshError struct {
	rejected bool
	err      error
}

func (e *oauthRefreshError) Error() string {
	return "refreshing the OAuth token failed: " + e.err.Error()
}
func (e *oauthRefreshError) Unwrap() error { return e.err }

// oauthRefresh redeems the refresh token under the lock for its key, after
// re-reading the store: another process may have refreshed or signed in.
func (a *app) oauthRefresh(ctx context.Context, store credStore, key string, seen oauthTokenRecord) (oauthTokenRecord, error) {
	locks, err := newCredLocks()
	if err != nil {
		return oauthTokenRecord{}, err
	}
	lock, err := locks.lockSession(ctx, key)
	if err != nil {
		return oauthTokenRecord{}, err
	}
	defer lock.Unlock()
	cur, err := store.ReadOAuthToken(key)
	if err = classifyStoreRead(store.Backend(), err); errors.Is(err, errStoreItemNotFound) {
		return oauthTokenRecord{}, errOAuthTokenGone
	} else if err != nil {
		return oauthTokenRecord{}, err
	}
	now := a.now()
	if cur.AccessToken != seen.AccessToken && oauthUsable(cur, now, oauthAccessMargin) {
		return cur, nil
	}
	if cur.RefreshToken == "" || cur.TokenEndpoint == "" {
		return oauthTokenRecord{}, &oauthRefreshError{rejected: true, err: errors.New("there is no refresh token")}
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {cur.RefreshToken},
		"client_id":     {cur.ClientID},
	}
	if cur.Resource != "" {
		form.Set("resource", cur.Resource)
	}
	out, err := a.tokenRequest(ctx, cur.TokenEndpoint, form)
	if err != nil {
		var te *oauthTokenError
		rejected := errors.As(err, &te) && te.rejected()
		if rejected {
			// Dead for good: removing it keeps `bmcp login` from trying it again.
			if derr := store.DeleteOAuthToken(key); derr != nil {
				a.warn("bmcp could not remove the rejected OAuth token from the %s credential store: %v", store.Backend(), derr)
			}
		}
		return oauthTokenRecord{}, &oauthRefreshError{rejected: rejected, err: err}
	}
	next := cur
	next.AccessToken, next.TokenType = out.AccessToken, out.TokenType
	next.ExpiresAt = expiresAt(now, out.ExpiresIn)
	if out.RefreshToken != "" {
		next.RefreshToken = out.RefreshToken
	}
	if out.Scope != "" {
		next.Scope = out.Scope
	}
	if err := store.WriteOAuthToken(key, next); err != nil {
		a.warn("bmcp could not save the refreshed OAuth token to the %s credential store (%v); it is used for this call", store.Backend(), err)
	}
	return next, nil
}

// oauthLoginCommand is the remedy: --url, --auth and --backend whenever a flag
// chose them, or the retry would sign in somewhere else.
func oauthLoginCommand(cfg effectiveConfig, backend resolvedBackend) string {
	cmd := "bmcp"
	if cfg.URLFromFlag {
		cmd += " --url " + cfg.URL
	}
	if cfg.AuthSource == "--auth" {
		cmd += " --auth " + cfg.Auth
	}
	if backend.FromFlag {
		cmd += " --backend " + string(backend.Name)
	}
	return cmd + " login"
}

// oauthAllowUI is the store-prompt gate the SSO path uses.
func (a *app) oauthAllowUI(cfg effectiveConfig) bool {
	return !cfg.NonInteractive && !a.machine && a.isInteractive()
}

// oauthAccessToken is a usable access token for cfg.URL: the stored one, or
// a refresh of it. It never opens a browser; a sign-in is `bmcp login`.
func (a *app) oauthAccessToken(ctx context.Context, cfg effectiveConfig) (string, error) {
	d, err := a.oauthDiscoveryFor(ctx, cfg, false)
	if err != nil {
		return "", authError{fmt.Errorf("OAuth discovery for %s failed: %w", sanitizeURL(cfg.URL), err)}
	}
	store, backend, err := a.openSSOStore(ctx, cfg, a.oauthAllowUI(cfg))
	if err != nil {
		return "", storeAuthError(cfg, fmt.Errorf("credential store: %w", err), backend)
	}
	loginNeeded := func(reason string) error {
		return authError{fmt.Errorf("%s; sign in again, run: %s", reason, oauthLoginCommand(cfg, backend))}
	}
	key := d.storeKey()
	rec, err := store.ReadOAuthToken(key)
	switch err = classifyStoreRead(store.Backend(), err); {
	case errors.Is(err, errStoreItemNotFound):
		return "", loginNeeded(fmt.Sprintf("there is no OAuth sign-in for %s in the %s credential store", sanitizeURL(cfg.URL), backend.Name))
	case err != nil:
		return "", storeAuthError(cfg, err, backend)
	}
	now := a.now()
	if oauthUsable(rec, now, oauthAccessMargin) {
		recordOAuthIssued(ctx, store, key, rec.AccessToken)
		return rec.AccessToken, nil
	}
	if rec.RefreshToken == "" {
		return "", loginNeeded(fmt.Sprintf("the OAuth access token expired at %s and cannot be refreshed", formatExpiry(rec.ExpiresAt)))
	}
	next, err := a.oauthRefresh(ctx, store, key, rec)
	var rerr *oauthRefreshError
	switch {
	case err == nil:
		recordOAuthIssued(ctx, store, key, next.AccessToken)
		return next.AccessToken, nil
	case errors.Is(err, errOAuthTokenGone), errors.As(err, &rerr) && rerr.rejected:
		return "", loginNeeded("the OAuth sign-in expired and its refresh was rejected")
	}
	return "", authError{err}
}

// storeAuthError is a credential store failure as an auth error; a locked
// store carries the command that unlocks it.
func storeAuthError(cfg effectiveConfig, err error, backend resolvedBackend) error {
	var locked *storeLockedError
	if errors.As(err, &locked) {
		return authError{&remediedError{msg: fmt.Sprintf("%s (%s store: %s)", locked.Remedy(oauthLoginCommand(cfg, backend)), locked.Backend, locked.Reason), err: err}}
	}
	return authError{err}
}

// issuedOAuthToken is the access token a request carried, so a gateway 401
// can retire exactly that one and leave the refresh token for the next call.
type issuedOAuthToken struct {
	store       credStore
	key         string
	accessToken string
}

func recordOAuthIssued(ctx context.Context, store credStore, key, token string) {
	if slot, ok := ctx.Value(ssoIssuedKey{}).(*ssoIssuedSlot); ok {
		slot.mu.Lock()
		slot.oauth = &issuedOAuthToken{store: store, key: key, accessToken: token}
		slot.mu.Unlock()
	}
}

// evictRejectedOAuthToken blanks the stored access token if it is still the
// rejected one, so the next call refreshes instead of resending it.
func evictRejectedOAuthToken(ctx context.Context, iss *issuedOAuthToken) error {
	if iss == nil {
		return nil
	}
	locks, err := newCredLocks()
	if err != nil {
		return err
	}
	lock, err := locks.lockSession(ctx, iss.key)
	if err != nil {
		return err
	}
	defer lock.Unlock()
	cur, err := iss.store.ReadOAuthToken(iss.key)
	if err != nil || cur.AccessToken != iss.accessToken {
		return nil
	}
	cur.AccessToken, cur.ExpiresAt = "", time.Time{}
	return iss.store.WriteOAuthToken(iss.key, cur)
}

// oauthLoginOutcome is what `bmcp login` reports in OAuth mode.
type oauthLoginOutcome struct {
	Issuer       string
	Backend      resolvedBackend
	ExpiresAt    time.Time
	AlreadyValid bool
	Refreshed    bool
	Refreshable  bool
}

// oauthLogin is `bmcp login` for an OAuth gateway: discovery afresh, then the
// stored token if it is good, a refresh if that works, and a browser otherwise.
func (a *app) oauthLogin(ctx context.Context, cfg effectiveConfig) (oauthLoginOutcome, error) {
	d, err := a.oauthDiscoveryFor(ctx, cfg, true)
	if err != nil {
		return oauthLoginOutcome{}, fmt.Errorf("OAuth discovery for %s failed: %w", sanitizeURL(cfg.URL), err)
	}
	store, backend, err := a.openSSOStore(ctx, cfg, true)
	out := oauthLoginOutcome{Issuer: d.Issuer, Backend: backend}
	if err != nil {
		return out, err
	}
	finish := func(rec oauthTokenRecord) oauthLoginOutcome {
		out.ExpiresAt, out.Refreshable = rec.ExpiresAt, rec.RefreshToken != ""
		return out
	}
	key := d.storeKey()
	rec, err := store.ReadOAuthToken(key)
	err = classifyStoreRead(store.Backend(), err)
	if err != nil && !errors.Is(err, errStoreItemNotFound) {
		return out, err
	}
	if err == nil {
		if oauthUsable(rec, a.now(), oauthLoginValidWindow) {
			out.AlreadyValid = true
			return finish(rec), nil
		}
		if rec.RefreshToken != "" {
			next, rerr := a.oauthRefresh(ctx, store, key, rec)
			if rerr == nil {
				out.Refreshed = true
				return finish(next), nil
			}
			var locked *storeLockedError
			if errors.As(rerr, &locked) {
				return out, rerr
			}
		}
	}
	fmt.Fprintf(a.prose(), "Signing in to %s. A browser opens on this machine, and bmcp blocks until the sign-in completes.\n", sanitizeURL(cfg.URL))
	tok, err := a.oauthBrowserSignIn(ctx, d)
	if err != nil {
		return out, err
	}
	// Saving must not be lost to a deadline that landed during the sign-in.
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	locks, err := newCredLocks()
	if err != nil {
		return out, err
	}
	lock, err := locks.lockSession(saveCtx, key)
	if err != nil {
		return out, err
	}
	defer lock.Unlock()
	if err := store.WriteOAuthToken(key, tok); err != nil {
		return out, fmt.Errorf("the sign-in succeeded but saving its token to the %s credential store failed: %w", backend.Name, err)
	}
	return finish(tok), nil
}

// oauthClear removes the sign-in for cfg.URL and its cached discovery.
func (a *app) oauthClear(ctx context.Context, cfg effectiveConfig, allowUI bool) (ssoClearOutcome, error) {
	d, err := a.oauthDiscoveryFor(ctx, cfg, false)
	if err != nil {
		return ssoClearOutcome{}, fmt.Errorf("OAuth discovery for %s failed, so bmcp cannot tell which sign-in to clear (bmcp clear --all clears every one): %w", sanitizeURL(cfg.URL), err)
	}
	store, backend, err := a.openSSOStore(ctx, cfg, allowUI)
	out := ssoClearOutcome{Backend: backend}
	if err != nil {
		return out, err
	}
	locks, err := newCredLocks()
	if err != nil {
		return out, err
	}
	lock, err := locks.lockSession(ctx, d.storeKey())
	if err != nil {
		return out, err
	}
	defer lock.Unlock()
	if err := store.DeleteOAuthToken(d.storeKey()); err != nil {
		return out, err
	}
	cache := readDiscoveryCache(cfg)
	delete(cache, cfg.URL)
	if err := writeDiscoveryCache(cfg, cache); err != nil {
		return out, err
	}
	out.Sessions = []string{sanitizeURL(cfg.URL)}
	return out, nil
}

// describeOAuthToken is doctor's view of the OAuth token: cached discovery and
// the store read without UI. Nothing is contacted and nothing is refreshed.
func (a *app) describeOAuthToken(ctx context.Context, cfg effectiveConfig) (string, bool) {
	d, ok := cachedDiscovery(cfg)
	if !ok {
		return "no sign-in recorded for this URL; run: " + oauthLoginCommand(cfg, resolvedBackend{}), true
	}
	store, backend, err := a.openSSOStore(ctx, cfg, false)
	if err != nil {
		var locked *storeLockedError
		if errors.As(err, &locked) {
			return fmt.Sprintf("not inspected (%s needs approval)", locked.Backend), true
		}
		return fmt.Sprintf("credential store: %v", err), false
	}
	rec, err := store.ReadOAuthToken(d.storeKey())
	var locked *storeLockedError
	switch err = classifyStoreRead(store.Backend(), err); {
	case errors.As(err, &locked):
		return fmt.Sprintf("not inspected (%s needs approval)", locked.Backend), true
	case errors.Is(err, errStoreItemNotFound):
		return fmt.Sprintf("%s, readable, no token from %s; run: %s", backend.Name, d.Issuer, oauthLoginCommand(cfg, backend)), true
	case err != nil:
		return fmt.Sprintf("%s, unreadable: %v", backend.Name, err), true
	}
	when := "expires"
	if !rec.ExpiresAt.After(a.now()) {
		when = "expired"
	}
	refresh := "no"
	if rec.RefreshToken != "" {
		refresh = "yes"
	}
	return fmt.Sprintf("%s, readable, token from %s %s %s, refreshable: %s", backend.Name, d.Issuer, when, formatExpiry(rec.ExpiresAt), refresh), true
}
