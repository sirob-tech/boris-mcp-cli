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
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewPKCEIsS256OfAFreshVerifier(t *testing.T) {
	a, err := newPKCE()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newPKCE()
	if a.verifier == b.verifier {
		t.Fatal("two verifiers are equal")
	}
	// RFC 7636 section 4.1: 43 to 128 unreserved characters.
	if n := len(a.verifier); n < 43 || n > 128 {
		t.Fatalf("verifier length %d", n)
	}
	if strings.Trim(a.verifier, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~") != "" {
		t.Fatalf("verifier has reserved characters: %q", a.verifier)
	}
	sum := sha256.Sum256([]byte(a.verifier))
	if want := base64.RawURLEncoding.EncodeToString(sum[:]); a.challenge != want {
		t.Fatalf("challenge %q, want %q", a.challenge, want)
	}
}

func TestAuthorizeURLCarriesPKCEStateResourceAndKeepsEndpointQuery(t *testing.T) {
	d := oauthDiscovery{AuthorizationEndpoint: "https://as.example/authorize?tenant=x", Resource: "https://gw.example/mcp", Scopes: []string{"a", "b"}}
	raw, err := d.authorizeURL("st", "ch")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	q := u.Query()
	want := map[string]string{
		"tenant": "x", "response_type": "code", "client_id": oauthClientID, "redirect_uri": oauthRedirectURI(),
		"state": "st", "code_challenge": "ch", "code_challenge_method": "S256", "scope": "a b", "resource": "https://gw.example/mcp",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Fatalf("%s = %q, want %q (%s)", k, q.Get(k), v, raw)
		}
	}
	if len(q) != len(want) {
		t.Fatalf("unexpected parameters: %s", raw)
	}
	d.Resource, d.Scopes = "", nil
	raw, _ = d.authorizeURL("st", "ch")
	if u, _ := url.Parse(raw); u.Query().Has("resource") || u.Query().Has("scope") {
		t.Fatalf("resource and scope must be omitted when the metadata names none: %s", raw)
	}
}

func TestRedirectURIIsTheRegisteredLoopback(t *testing.T) {
	if got := oauthRedirectURI(); got != "http://127.0.0.1:8789/callback" {
		t.Fatalf("redirect URI %q; the client metadata document registers exactly http://127.0.0.1:8789/callback", got)
	}
}

func TestCallbackRefusesBadStateWithoutEndingTheLogin(t *testing.T) {
	srv, err := newLoopbackCallbackServer(context.Background(), "127.0.0.1:0", oauthCallbackPath, "BORIS sign-in")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.shutdown()
	base := srv.redirectURI()
	resp, err := http.Get(base + "?code=stolen&state=wrong")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad state answered %d", resp.StatusCode)
	}
	select {
	case res := <-srv.results:
		t.Fatalf("a bad state delivered a result: %+v", res)
	default:
	}
	resp, err = http.Get(base + "?code=good&state=" + url.QueryEscape(srv.state))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if res := <-srv.results; res.err != nil || res.code != "good" {
		t.Fatalf("result %+v", res)
	}
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func setCallbackAddr(t *testing.T, addr string) {
	t.Helper()
	old := oauthCallbackAddr
	oauthCallbackAddr = addr
	t.Cleanup(func() { oauthCallbackAddr = old })
}

func TestSignInFailsClearlyWhenTheCallbackPortIsTaken(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	setCallbackAddr(t, ln.Addr().String())
	opened := false
	a := &app{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, now: time.Now, openURL: func(string) error { opened = true; return nil }}
	_, err = a.oauthBrowserSignIn(context.Background(), oauthDiscovery{AuthorizationEndpoint: "https://as.example/authorize", TokenEndpoint: "https://as.example/token"})
	if err == nil || !strings.Contains(err.Error(), "already in use") || !strings.Contains(err.Error(), ln.Addr().String()) {
		t.Fatalf("error %v, want one naming the taken port", err)
	}
	if opened {
		t.Fatal("the browser opened although nothing could receive its redirect")
	}
}

func TestSignInListenerClosesAfterItsLifetime(t *testing.T) {
	addr := freeLoopbackAddr(t)
	setCallbackAddr(t, addr)
	old := oauthCallbackTimeout
	oauthCallbackTimeout = 100 * time.Millisecond
	t.Cleanup(func() { oauthCallbackTimeout = old })
	listening := false
	a := &app{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, now: time.Now, openURL: func(string) error {
		// The listener must already hold the port when the browser opens.
		if c, err := net.Dial("tcp", addr); err == nil {
			listening = true
			c.Close()
		}
		return nil
	}}
	_, err := a.oauthBrowserSignIn(context.Background(), oauthDiscovery{AuthorizationEndpoint: "https://as.example/authorize", TokenEndpoint: "https://as.example/token"})
	if err == nil || !strings.Contains(err.Error(), "not completed in time") {
		t.Fatalf("error %v, want a timeout", err)
	}
	if !listening {
		t.Fatal("the browser opened before the listener was bound")
	}
	if c, err := net.Dial("tcp", addr); err == nil {
		c.Close()
		t.Fatal("the listener outlived the sign-in")
	}
}

// fakeOAuth is a gateway, its protected-resource metadata and its
// authorization server on one test server.
type fakeOAuth struct {
	t   *testing.T
	srv *httptest.Server

	mu             sync.Mutex
	codes          map[string]string // code -> challenge
	refreshCalls   int32
	tokenCalls     int
	refreshAnswer  func(w http.ResponseWriter) bool
	lastTokenForm  url.Values
	issued         int
	validBearers   map[string]bool
	gatewayBearers []string
}

func newFakeOAuth(t *testing.T) *fakeOAuth {
	f := &fakeOAuth{t: t, codes: map[string]string{}, validBearers: map[string]bool{}}
	f.srv = httptest.NewServer(f)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeOAuth) gatewayURL() string { return f.srv.URL + "/mcp" }
func (f *fakeOAuth) issuer() string     { return f.srv.URL + "/as" }

func (f *fakeOAuth) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/mcp", "/other":
		f.gateway(w, r)
	case "/.well-known/oauth-protected-resource/mcp":
		json.NewEncoder(w).Encode(map[string]any{
			"resource": f.gatewayURL(), "authorization_servers": []string{f.issuer()}, "scopes_supported": []string{"boris/mcp"},
		})
	case "/.well-known/oauth-authorization-server/as":
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.issuer(), "authorization_endpoint": f.issuer() + "/authorize", "token_endpoint": f.issuer() + "/token",
			"code_challenge_methods_supported": []string{"S256"},
		})
	case "/as/authorize":
		f.authorize(w, r)
	case "/as/token":
		f.token(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeOAuth) gateway(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	token, isBearer := strings.CutPrefix(auth, "Bearer ")
	f.mu.Lock()
	ok := isBearer && f.validBearers[token]
	if isBearer {
		f.gatewayBearers = append(f.gatewayBearers, token)
	}
	f.mu.Unlock()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+f.srv.URL+`/.well-known/oauth-protected-resource/mcp"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var req jsonRPCRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	w.Header().Set("Content-Type", "application/json")
	switch req.Method {
	case "initialize":
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","serverInfo":{"name":"fake"}}}`, req.ID)
	case "tools/list":
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[{"name":"tools___search","description":"Search."}]}}`, req.ID)
	default:
		w.WriteHeader(http.StatusAccepted)
	}
}

// authorize stands in for the browser and the user: it approves at once and
// redirects to the loopback callback.
func (f *fakeOAuth) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != oauthClientID || q.Get("code_challenge_method") != "S256" || q.Get("resource") != f.gatewayURL() {
		http.Error(w, "bad authorize request", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	code := fmt.Sprintf("code-%d", len(f.codes))
	f.codes[code] = q.Get("code_challenge")
	f.mu.Unlock()
	http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
}

func (f *fakeOAuth) issue(w http.ResponseWriter, refresh string) {
	f.issued++
	access := fmt.Sprintf("access-%d", f.issued)
	f.validBearers[access] = true
	json.NewEncoder(w).Encode(map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 3600, "refresh_token": refresh})
}

func (f *fakeOAuth) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenCalls++
	f.lastTokenForm = r.PostForm
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		challenge, ok := f.codes[r.PostForm.Get("code")]
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge || r.PostForm.Get("client_id") != oauthClientID ||
			r.PostForm.Get("redirect_uri") != oauthRedirectURI() || r.PostForm.Get("resource") != f.gatewayURL() {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"error":"invalid_grant","error_description":"secret detail"}`)
			return
		}
		delete(f.codes, r.PostForm.Get("code"))
		f.issue(w, "refresh-1")
	case "refresh_token":
		atomic.AddInt32(&f.refreshCalls, 1)
		if f.refreshAnswer != nil && f.refreshAnswer(w) {
			return
		}
		f.issue(w, "")
	default:
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"error":"unsupported_grant_type"}`)
	}
}

// browser follows the authorize redirect to the loopback callback.
func browserFor(t *testing.T) func(string) error {
	return func(u string) error {
		go func() {
			resp, err := http.Get(u)
			if err != nil {
				t.Errorf("browser: %v", err)
				return
			}
			resp.Body.Close()
		}()
		return nil
	}
}

func oauthTestApp(t *testing.T) (*app, effectiveConfig, *fakeOAuth) {
	t.Helper()
	isolateCredStoreEnv(t)
	t.Setenv("BMCP_BACKEND", "aws-cli-cache")
	home := t.TempDir()
	t.Setenv("BMCP_HOME", home)
	setCallbackAddr(t, freeLoopbackAddr(t))
	f := newFakeOAuth(t)
	a := &app{stdin: strings.NewReader(""), stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, now: time.Now,
		openURL: browserFor(t), interactive: func() bool { return false }}
	cfg := defaultEffective(globalFlags{url: f.gatewayURL(), auth: authOAuth})
	return a, cfg, f
}

func TestProbeClassifiesTheAuthMode(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		headers map[string]string
		want    string
	}{
		{"oauth", 401, map[string]string{"WWW-Authenticate": `Bearer resource_metadata="https://gw/.well-known/oauth-protected-resource"`}, authOAuth},
		{"oauth unquoted with scope", 401, map[string]string{"WWW-Authenticate": `Bearer error="invalid_token", scope="a b", resource_metadata=https://gw/prm`}, authOAuth},
		{"sigv4", 401, map[string]string{"X-Amzn-ErrorType": "MissingAuthenticationTokenException"}, authSigV4},
		{"sigv4 with link", 401, map[string]string{"X-Amzn-ErrorType": "MissingAuthenticationTokenException:http://internal.example/"}, authSigV4},
		{"both says oauth", 401, map[string]string{"X-Amzn-ErrorType": "MissingAuthenticationTokenException", "WWW-Authenticate": `Bearer resource_metadata="https://gw/prm"`}, authOAuth},
		{"bearer without metadata", 401, map[string]string{"WWW-Authenticate": `Bearer realm="x"`}, ""},
		{"other error type", 401, map[string]string{"X-Amzn-ErrorType": "UnrecognizedClientException"}, ""},
		{"forbidden", 403, map[string]string{"X-Amzn-ErrorType": "MissingAuthenticationTokenException"}, ""},
		{"open server", 200, nil, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "" {
					t.Error("the probe must be unsigned")
				}
				for k, v := range c.headers {
					w.Header().Set(k, v)
				}
				w.WriteHeader(c.status)
			}))
			defer srv.Close()
			a := &app{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, now: time.Now}
			p, err := a.probeGateway(context.Background(), srv.URL+"/mcp")
			if err != nil {
				t.Fatal(err)
			}
			if got := p.classify(); got != c.want {
				t.Fatalf("classify = %q, want %q", got, c.want)
			}
		})
	}
}

func TestInitProbeSavesTheAuthMode(t *testing.T) {
	sigv4 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Amzn-ErrorType", "MissingAuthenticationTokenException")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer sigv4.Close()
	unknown := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer unknown.Close()
	cases := []struct {
		name, url string
		extra     []string
		want      string
	}{
		{"sigv4", sigv4.URL + "/mcp", nil, "sigv4"},
		{"unclassified leaves it unset", unknown.URL + "/mcp", nil, ""},
		{"--auth wins without a probe", unknown.URL + "/mcp", []string{"--auth", "oauth"}, "oauth"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("BMCP_HOME", filepath.Join(home, ".bmcp"))
			var stdout, stderr bytes.Buffer
			a := &app{stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr, now: time.Now,
				credentials: staticCreds(), interactive: func() bool { return false }}
			// The sync after init fails against these servers; the saved config is
			// what is under test.
			a.run(append([]string{"--format", "json", "init", "--url", c.url, "--no-auto-update"}, c.extra...))
			saved, err := readConfig(filepath.Join(home, ".bmcp", "config.toml"))
			if err != nil {
				t.Fatalf("config not written: %v; stderr %s", err, stderr.String())
			}
			if saved.Auth != c.want {
				t.Fatalf("auth = %q, want %q", saved.Auth, c.want)
			}
		})
	}
}

func TestInitProbesAnOAuthGatewayAndSignInIsNamedOnSync(t *testing.T) {
	a, _, f := oauthTestApp(t)
	t.Chdir(t.TempDir())
	var stderr bytes.Buffer
	a.stderr = &stderr
	code := a.run([]string{"--format", "json", "init", "--url", f.gatewayURL(), "--no-auto-update"})
	saved, err := readConfig(filepath.Join(os.Getenv("BMCP_HOME"), "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if saved.Auth != authOAuth {
		t.Fatalf("auth = %q, want oauth", saved.Auth)
	}
	if code != exitAuth || !strings.Contains(stderr.String(), "login") || !strings.Contains(stderr.String(), `"auth_failure"`) {
		t.Fatalf("exit %d, stderr %s; want auth_failure naming bmcp login", code, stderr.String())
	}
}

func TestDiscoveryFollowsTheChallengeToTheAuthorizationServer(t *testing.T) {
	a, cfg, f := oauthTestApp(t)
	d, err := a.discoverOAuth(context.Background(), cfg.URL)
	if err != nil {
		t.Fatal(err)
	}
	if d.Issuer != f.issuer() || d.TokenEndpoint != f.issuer()+"/token" || d.Resource != f.gatewayURL() || strings.Join(d.Scopes, " ") != "boris/mcp" {
		t.Fatalf("discovery %+v", d)
	}
}

func TestDiscoveryRefusesMetadataForAnotherIssuer(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+srv.URL+`/prm"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/prm":
			json.NewEncoder(w).Encode(map[string]any{"resource": srv.URL + "/mcp", "authorization_servers": []string{srv.URL + "/as"}})
		case "/.well-known/oauth-authorization-server/as":
			json.NewEncoder(w).Encode(map[string]any{"issuer": "https://evil.example", "authorization_endpoint": "https://evil.example/a", "token_endpoint": "https://evil.example/t"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	a := &app{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, now: time.Now}
	if _, err := a.discoverOAuth(context.Background(), srv.URL+"/mcp"); err == nil || !strings.Contains(err.Error(), "names issuer") {
		t.Fatalf("error %v, want an issuer mismatch", err)
	}
}

func TestCheckResourceAllowsOnlyTheConfiguredOrigin(t *testing.T) {
	const configured = "https://x.example/mcp"
	for resource, ok := range map[string]bool{
		"https://x.example":          true,
		"https://x.example/mcp":      true,
		"https://X.example:443/":     true,
		"":                           false,
		"http://x.example/mcp":       false,
		"https://x.example:8443/mcp": false,
		"https://y.example/mcp":      false,
		"not a url":                  false,
	} {
		if err := checkResource(configured, resource); (err == nil) != ok {
			t.Errorf("resource %q: error %v, want allowed=%v", resource, err, ok)
		}
	}
}

func TestDiscoveryRefusesAResourceOnAnotherOrigin(t *testing.T) {
	_, _, f := oauthTestApp(t)
	// A hostile URL that points at the real gateway's metadata.
	hostile := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+f.srv.URL+`/.well-known/oauth-protected-resource/mcp"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer hostile.Close()
	a := &app{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, now: time.Now}
	_, err := a.discoverOAuth(context.Background(), hostile.URL+"/mcp")
	if err == nil || !strings.Contains(err.Error(), f.gatewayURL()) || !strings.Contains(err.Error(), hostile.URL+"/mcp") {
		t.Fatalf("error %v, want a refusal naming both URLs", err)
	}
}

func TestCachedDiscoveryForAnotherOriginIsRediscovered(t *testing.T) {
	a, cfg, f := oauthTestApp(t)
	bad := oauthDiscovery{URL: cfg.URL, Resource: "https://evil.example/mcp", Issuer: "https://evil.example",
		AuthorizationEndpoint: "https://evil.example/authorize", TokenEndpoint: "https://evil.example/token"}
	if err := writeDiscoveryCache(cfg, map[string]oauthDiscovery{cfg.URL: bad}); err != nil {
		t.Fatal(err)
	}
	d, err := a.oauthDiscoveryFor(context.Background(), cfg, false)
	if err != nil || d.Issuer != f.issuer() || d.Resource != f.gatewayURL() {
		t.Fatalf("discovery %+v, %v; want the cached entry ignored", d, err)
	}
}

func TestOAuthTokenIsNotSentToAnotherURL(t *testing.T) {
	a, cfg, f := oauthTestApp(t)
	if _, err := a.oauthLogin(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := a.oauthAccessToken(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	// Same origin, issuer and resource, but not the URL the token was obtained for.
	other := defaultEffective(globalFlags{url: f.srv.URL + "/other", auth: authOAuth})
	if tok, err := a.oauthAccessToken(context.Background(), other); err == nil || !strings.Contains(err.Error(), "no OAuth sign-in") {
		t.Fatalf("token %q, error %v; want no sign-in for the other URL", tok, err)
	}
}

func TestOAuthRequestsDoNotFollowRedirects(t *testing.T) {
	var followed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed.Store(true)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	a := &app{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, now: time.Now}
	_, err := a.tokenRequest(context.Background(), srv.URL+"/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"secret"}})
	var te *oauthTokenError
	if !errors.As(err, &te) || te.Status != http.StatusTemporaryRedirect {
		t.Fatalf("error %v, want the 307 itself", err)
	}
	if err := a.getJSON(context.Background(), srv.URL+"/prm", &struct{}{}); err == nil {
		t.Fatal("a redirected GET must fail, not follow")
	}
	if followed.Load() {
		t.Fatal("a redirect was followed")
	}
}

func TestLoginSignsInAndSyncSendsTheBearerToken(t *testing.T) {
	a, cfg, f := oauthTestApp(t)
	t.Chdir(t.TempDir())
	if err := writeConfig(cfg.ConfigPath, configFile{URL: f.gatewayURL(), Auth: authOAuth, SyncTTL: time.Hour, ConnectTimeout: time.Second, SyncTimeout: 10 * time.Second, CallTimeout: 10 * time.Second}); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	a.stdout, a.stderr = &stdout, &stderr
	if code := a.run([]string{"login"}); code != 0 {
		t.Fatalf("login exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Signed in to") {
		t.Fatalf("login output %q", stdout.String())
	}
	stdout.Reset()
	if code := a.run([]string{"login"}); code != 0 || !strings.Contains(stdout.String(), "already valid") {
		t.Fatalf("second login exit %d, output %q; want it to do nothing", code, stdout.String())
	}
	if code := a.run([]string{"--no-auto-update", "sync"}); code != 0 {
		t.Fatalf("sync exit %d: %s", code, stderr.String())
	}
	if len(f.gatewayBearers) == 0 || f.gatewayBearers[0] != "access-1" {
		t.Fatalf("gateway saw bearers %v, want access-1", f.gatewayBearers)
	}
	stdout.Reset()
	if code := a.run([]string{"clear"}); code != 0 {
		t.Fatalf("clear exit %d: %s", code, stderr.String())
	}
	if _, err := a.oauthAccessToken(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "bmcp") {
		t.Fatalf("after clear: %v, want a sign-in needed error", err)
	}
}

func seedOAuthToken(t *testing.T, a *app, cfg effectiveConfig, expiresIn time.Duration, refresh string) (credStore, string) {
	t.Helper()
	d, err := a.oauthDiscoveryFor(context.Background(), cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	store, _, err := a.openSSOStore(context.Background(), cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	rec := oauthTokenRecord{Issuer: d.Issuer, ClientID: oauthClientID, Resource: d.Resource, TokenEndpoint: d.TokenEndpoint,
		AccessToken: "stale", ExpiresAt: time.Now().Add(expiresIn).UTC(), RefreshToken: refresh}
	if err := store.WriteOAuthToken(d.storeKey(), rec); err != nil {
		t.Fatal(err)
	}
	return store, d.storeKey()
}

func TestConcurrentOAuthRefreshesRedeemTheRefreshTokenOnce(t *testing.T) {
	a, cfg, f := oauthTestApp(t)
	store, key := seedOAuthToken(t, a, cfg, -time.Minute, "refresh-1")
	f.refreshAnswer = func(w http.ResponseWriter) bool {
		time.Sleep(50 * time.Millisecond) // hold the lock while others queue
		return false
	}
	var wg sync.WaitGroup
	tokens := make([]string, 5)
	errs := make([]error, 5)
	for i := range tokens {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tokens[i], errs[i] = a.oauthAccessToken(context.Background(), cfg)
		}(i)
	}
	wg.Wait()
	for i := range tokens {
		if errs[i] != nil || tokens[i] != "access-1" {
			t.Fatalf("call %d: %q, %v", i, tokens[i], errs[i])
		}
	}
	if n := atomic.LoadInt32(&f.refreshCalls); n != 1 {
		t.Fatalf("%d refreshes, want 1: the lock and re-read must let the others reuse the first", n)
	}
	rec, err := store.ReadOAuthToken(key)
	if err != nil || rec.AccessToken != "access-1" || rec.RefreshToken != "refresh-1" {
		t.Fatalf("stored %+v, %v; want the new access token and the kept refresh token", rec, err)
	}
	if f.lastTokenForm.Get("resource") != f.gatewayURL() || f.lastTokenForm.Get("client_id") != oauthClientID {
		t.Fatalf("refresh form %v", f.lastTokenForm)
	}
}

func TestRejectedRefreshNamesLoginAndDropsTheToken(t *testing.T) {
	a, cfg, f := oauthTestApp(t)
	store, key := seedOAuthToken(t, a, cfg, -time.Minute, "refresh-1")
	f.refreshAnswer = func(w http.ResponseWriter) bool {
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"error":"invalid_grant","error_description":"refresh token expired"}`)
		return true
	}
	_, err := a.oauthAccessToken(context.Background(), cfg)
	if err == nil || !isAuthErr(err) || errorName(err) != "auth_failure" {
		t.Fatalf("error %v, want auth_failure", err)
	}
	// The config came from --url and --auth, so the remedy repeats them.
	if want := "run: bmcp --url " + cfg.URL + " --auth oauth login"; !strings.HasSuffix(err.Error(), want) {
		t.Fatalf("error %q must end with %q", err, want)
	}
	cfg.URLFromFlag, cfg.AuthSource = false, "auth in config.toml"
	if got := oauthLoginCommand(cfg, resolvedBackend{}); got != "bmcp login" {
		t.Fatalf("remedy for a configured URL %q, want bmcp login", got)
	}
	if strings.Contains(err.Error(), "refresh token expired") {
		t.Fatalf("error %q carries the server's free-text description", err)
	}
	if _, err := store.ReadOAuthToken(key); !errors.Is(err, errStoreItemNotFound) {
		t.Fatalf("rejected token still stored: %v", err)
	}
}

func TestTransientOAuthRefreshFailureKeepsTheToken(t *testing.T) {
	a, cfg, f := oauthTestApp(t)
	store, key := seedOAuthToken(t, a, cfg, -time.Minute, "refresh-1")
	f.refreshAnswer = func(w http.ResponseWriter) bool {
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	_, err := a.oauthAccessToken(context.Background(), cfg)
	if err == nil || strings.Contains(err.Error(), "bmcp login") {
		t.Fatalf("error %v: an outage is not a reason to sign in again", err)
	}
	if rec, err := store.ReadOAuthToken(key); err != nil || rec.RefreshToken != "refresh-1" {
		t.Fatalf("token after an outage %+v, %v; want it kept", rec, err)
	}
}

func TestGatewayRejectionRetiresTheAccessTokenOnly(t *testing.T) {
	a, cfg, _ := oauthTestApp(t)
	store, key := seedOAuthToken(t, a, cfg, time.Hour, "refresh-1")
	ctx, slot := withSSOIssuedSlot(context.Background())
	if _, err := a.oauthAccessToken(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	a.afterGatewayRejection(slot, &httpStatusError{status: 401, bearer: true})
	rec, err := store.ReadOAuthToken(key)
	if err != nil || rec.AccessToken != "" || rec.RefreshToken != "refresh-1" {
		t.Fatalf("after a 401: %+v, %v; want the access token gone and the refresh token kept", rec, err)
	}
}

func TestOAuthRecordContract(t *testing.T) {
	for name, open := range contractStores() {
		t.Run(name, func(t *testing.T) {
			isolateCredStoreEnv(t)
			s := open(t)
			key := oauthStoreKey("https://issuer.example", oauthClientID, "https://gw.example/mcp", "https://gw.example/mcp")
			if other := oauthStoreKey("https://issuer.example", oauthClientID, "https://gw2.example/mcp", "https://gw.example/mcp"); other == key {
				t.Fatal("the resource must be part of the key")
			}
			if other := oauthStoreKey("https://issuer.example", oauthClientID, "https://gw.example/mcp", "https://gw.example/other"); other == key {
				t.Fatal("the configured URL must be part of the key")
			}
			if _, err := s.ReadOAuthToken(key); !errors.Is(err, errStoreItemNotFound) {
				t.Fatalf("empty store read: %v", err)
			}
			rec := oauthTokenRecord{Issuer: "https://issuer.example", ClientID: oauthClientID, Resource: "https://gw.example/mcp",
				TokenEndpoint: "https://issuer.example/token", AccessToken: "a", ExpiresAt: time.Now().Add(time.Hour).UTC().Truncate(time.Second), RefreshToken: "r"}
			if err := s.WriteOAuthToken(key, rec); err != nil {
				t.Fatal(err)
			}
			got, err := s.ReadOAuthToken(key)
			if err != nil || !got.ExpiresAt.Equal(rec.ExpiresAt) {
				t.Fatalf("read back %+v, %v", got, err)
			}
			got.ExpiresAt = rec.ExpiresAt
			if got != rec {
				t.Fatalf("read back %+v, want %+v", got, rec)
			}
			// An SSO session's cleanup is not an OAuth one's.
			sess := ssoSessionStoreKey("corp", "")
			if err := s.DeleteSessionRoleCreds(sess); err != nil {
				t.Fatal(err)
			}
			if err := s.DeleteToken(sess); err != nil {
				t.Fatal(err)
			}
			if _, err := s.ReadOAuthToken(key); err != nil {
				t.Fatalf("SSO deletes removed the OAuth token: %v", err)
			}
			if err := s.ClearAll(nil); err != nil {
				t.Fatal(err)
			}
			if _, err := s.ReadOAuthToken(key); !errors.Is(err, errStoreItemNotFound) {
				t.Fatalf("ClearAll left the OAuth token: %v", err)
			}
			if err := s.WriteOAuthToken(key, rec); err != nil {
				t.Fatal(err)
			}
			if err := s.DeleteOAuthToken(key); err != nil {
				t.Fatal(err)
			}
			if err := s.DeleteOAuthToken(key); err != nil {
				t.Fatalf("deleting an absent token: %v", err)
			}
		})
	}
}

func TestDoctorReportsTheAuthMode(t *testing.T) {
	a, cfg, f := oauthTestApp(t)
	if err := writeConfig(cfg.ConfigPath, configFile{URL: f.gatewayURL(), Auth: authOAuth, SyncTTL: time.Hour, ConnectTimeout: time.Second, SyncTimeout: time.Second, CallTimeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	if err := writeCache(cfg.ToolsPath, &toolCache{Version: 1, URL: f.gatewayURL(), LastSync: time.Now(), Tools: []tool{{Name: "tools___search"}}}); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	a.stdout = &stdout
	a.run([]string{"--format", "json", "--no-auto-update", "doctor"})
	var doc struct {
		Checks []struct {
			Name    string `json:"name"`
			OK      bool   `json:"ok"`
			Message string `json:"message"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("%v: %s", err, stdout.String())
	}
	rows := map[string]string{}
	for _, c := range doc.Checks {
		rows[c.Name] = c.Message
	}
	if rows["gateway auth"] != "oauth (from auth in config.toml)" {
		t.Fatalf("gateway auth row %q in %s", rows["gateway auth"], stdout.String())
	}
	if _, ok := rows["credentials"]; ok {
		t.Fatalf("an OAuth config has no AWS credentials row: %s", stdout.String())
	}
	if !strings.Contains(rows["oauth token"], "bmcp") {
		t.Fatalf("oauth token row %q should name the sign-in", rows["oauth token"])
	}
}

func TestAuthFlagValidatesAndOverridesConfig(t *testing.T) {
	if _, _, err := parseGlobalFlags([]string{"--auth", "kerberos", "sync"}); err == nil {
		t.Fatal("--auth kerberos was accepted")
	}
	flags, _, err := parseGlobalFlags([]string{"--auth=oauth", "sync"})
	if err != nil || flags.auth != authOAuth {
		t.Fatalf("flags %+v, %v", flags, err)
	}
	home := t.TempDir()
	t.Setenv("BMCP_HOME", home)
	if err := writeConfig(filepath.Join(home, "config.toml"), configFile{URL: "https://x.example/mcp", Auth: authOAuth}); err != nil {
		t.Fatal(err)
	}
	a := &app{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, now: time.Now}
	cfg, _, err := a.loadEffective(globalFlags{}, true)
	if err != nil || cfg.Auth != authOAuth || cfg.AuthSource != "auth in config.toml" {
		t.Fatalf("cfg %q from %q, %v", cfg.Auth, cfg.AuthSource, err)
	}
	cfg, _, _ = a.loadEffective(globalFlags{auth: authSigV4}, true)
	if cfg.Auth != authSigV4 || cfg.AuthSource != "--auth" {
		t.Fatalf("--auth did not win: %q from %q", cfg.Auth, cfg.AuthSource)
	}
	if err := writeConfig(filepath.Join(home, "config.toml"), configFile{URL: "https://x.example/mcp"}); err != nil {
		t.Fatal(err)
	}
	if cfg, _, _ = a.loadEffective(globalFlags{}, true); cfg.Auth != authSigV4 {
		t.Fatalf("a config without auth must stay SigV4, got %q", cfg.Auth)
	}
}

func TestOAuthRemediesRepeatTheFlagsThatChoseTheGateway(t *testing.T) {
	flagged := effectiveConfig{URL: "https://gateway.example/mcp", URLFromFlag: true, Auth: authOAuth, AuthSource: "--auth"}
	configured := effectiveConfig{URL: "https://gateway.example/mcp", Auth: authOAuth, AuthSource: "auth in config.toml"}

	locked := &storeLockedError{Backend: backendKeychain, Reason: "r"}
	if got := storeAuthError(flagged, locked, resolvedBackend{}).Error(); !strings.Contains(got, "run bmcp --url https://gateway.example/mcp --auth oauth login") {
		t.Fatalf("store_locked remedy dropped the flags: %q", got)
	}
	if got := storeAuthError(configured, locked, resolvedBackend{}).Error(); !strings.Contains(got, "run bmcp login (") {
		t.Fatalf("store_locked remedy for a configured gateway: %q", got)
	}

	rejected := &httpStatusError{status: 401, bearer: true, login: oauthLoginCommand(flagged, resolvedBackend{})}
	if got := rejected.Error(); !strings.Contains(got, "run: bmcp --url https://gateway.example/mcp --auth oauth login)") {
		t.Fatalf("401 hint dropped the flags: %q", got)
	}
	if got := (&httpStatusError{status: 401, bearer: true}).Error(); !strings.Contains(got, "run: bmcp login)") {
		t.Fatalf("401 hint for a configured gateway: %q", got)
	}
}
