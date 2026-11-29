package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

func TestAgentCoreGatewayHost(t *testing.T) {
	cases := []struct {
		url, id, region string
		ok              bool
	}{
		{"https://gw-abc123.gateway.bedrock-agentcore.eu-west-1.amazonaws.com/mcp", "gw-abc123", "eu-west-1", true},
		{"https://GW-ABC.Gateway.Bedrock-AgentCore.us-east-1.amazonaws.com/mcp", "gw-abc", "us-east-1", true},
		{"https://mcp.example.com/mcp", "", "", false},
		{"http://gw.gateway.bedrock-agentcore.eu-west-1.amazonaws.com/mcp", "", "", false},
		{"https://x.gw.gateway.bedrock-agentcore.eu-west-1.amazonaws.com/mcp", "", "", false},
		{"https://gw.gateway.bedrock-agentcore.eu-west-1.amazonaws.com.evil.example/mcp", "", "", false},
		{"http://127.0.0.1:8080/mcp", "", "", false},
	}
	for _, c := range cases {
		id, region, ok := agentCoreGateway(c.url)
		if id != c.id || region != c.region || ok != c.ok {
			t.Errorf("%s: got %q %q %v, want %q %q %v", c.url, id, region, ok, c.id, c.region, c.ok)
		}
	}
}

func decodeProof(t *testing.T, header string) *url.URL {
	t.Helper()
	enc, ok := strings.CutPrefix(header, "v1.")
	if !ok {
		t.Fatalf("header %q lacks the v1. prefix", header)
	}
	if strings.ContainsAny(enc, "+/=") {
		t.Fatalf("header is not unpadded base64url: %q", enc)
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestSTSProofIsAPresignedGetCallerIdentity(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	for _, withToken := range []bool{true, false} {
		creds := aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret"}
		if withToken {
			creds.SessionToken = "session-token"
		}
		header, err := stsProof(context.Background(), creds, "gw-abc", "eu-west-1", now)
		if err != nil {
			t.Fatal(err)
		}
		u := decodeProof(t, header)
		if u.Scheme != "https" || u.Host != "sts.eu-west-1.amazonaws.com" || u.Path != "/" || u.User != nil || u.Fragment != "" {
			t.Fatalf("proof URL %s, want https://sts.eu-west-1.amazonaws.com/", u)
		}
		q := u.Query()
		want := []string{"Action", "Version", "X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date", "X-Amz-Expires", "X-Amz-SignedHeaders", "X-Amz-Signature"}
		if withToken {
			want = append(want, "X-Amz-Security-Token")
		}
		var got []string
		for k, v := range q {
			if len(v) != 1 {
				t.Fatalf("%s repeated: %v", k, v)
			}
			got = append(got, k)
		}
		sort.Strings(got)
		sort.Strings(want)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("query keys %v, want exactly %v", got, want)
		}
		checks := map[string]string{
			"Action": "GetCallerIdentity", "Version": "2011-06-15", "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
			"X-Amz-Credential": "AKIDEXAMPLE/20261128/eu-west-1/sts/aws4_request", "X-Amz-Date": "20261128T120000Z",
			"X-Amz-Expires": "900", "X-Amz-SignedHeaders": "host;x-boris-gateway-id",
		}
		if withToken {
			checks["X-Amz-Security-Token"] = "session-token"
		}
		for k, v := range checks {
			if q.Get(k) != v {
				t.Fatalf("%s = %q, want %q", k, q.Get(k), v)
			}
		}
		if len(q.Get("X-Amz-Signature")) != 64 {
			t.Fatalf("signature %q", q.Get("X-Amz-Signature"))
		}
	}
}

func TestSTSProofSignsTheGatewayID(t *testing.T) {
	now := time.Now().UTC()
	creds := aws.Credentials{AccessKeyID: "AKID", SecretAccessKey: "secret"}
	a, _ := stsProof(context.Background(), creds, "gw-one", "eu-west-1", now)
	b, _ := stsProof(context.Background(), creds, "gw-two", "eu-west-1", now)
	sa, sb := decodeProof(t, a).Query().Get("X-Amz-Signature"), decodeProof(t, b).Query().Get("X-Amz-Signature")
	if sa == sb {
		t.Fatal("the signature does not depend on the gateway id, so the id is not signed")
	}
	if strings.Contains(string(mustDecode(t, a)), "gw-one") {
		t.Fatal("the gateway id must be signed but not sent")
	}
}

func mustDecode(t *testing.T, header string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(header, "v1."))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSTSProofRefusesAnOversizedHeader(t *testing.T) {
	creds := aws.Credentials{AccessKeyID: "AKID", SecretAccessKey: "secret", SessionToken: strings.Repeat("t", 5000)}
	_, err := stsProof(context.Background(), creds, "gw", "eu-west-1", time.Now())
	if err == nil || !strings.Contains(err.Error(), "6144") {
		t.Fatalf("error %v, want the size limit named", err)
	}
	creds.SessionToken = strings.Repeat("t", 1000)
	h, err := stsProof(context.Background(), creds, "gw", "eu-west-1", time.Now())
	if err != nil || len(h) > stsProofMaxBytes {
		t.Fatalf("a normal token: %d bytes, %v", len(h), err)
	}
}

type capturingDoer struct{ reqs []*http.Request }

func (c *capturingDoer) Do(r *http.Request) (*http.Response, error) {
	c.reqs = append(c.reqs, r)
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{}}`))}, nil
}

func TestSigV4CallsCarryAProofFromTheSameCredentials(t *testing.T) {
	doer := &capturingDoer{}
	a := &app{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, now: time.Now, httpClient: doer,
		credentials: func(context.Context, effectiveConfig) (aws.Credentials, string, error) {
			return aws.Credentials{AccessKeyID: "AKIDSNAPSHOT", SecretAccessKey: "s", SessionToken: "tok"}, "eu-west-1", nil
		}}
	cfg := defaultEffective(globalFlags{url: "https://gw-abc.gateway.bedrock-agentcore.eu-west-1.amazonaws.com/mcp"})
	cfg.Service = "bedrock-agentcore"
	c, err := a.newMCPClient(context.Background(), cfg, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(doer.reqs) < 2 {
		t.Fatalf("%d requests", len(doer.reqs))
	}
	for _, r := range doer.reqs {
		proof := r.Header.Get(stsProofHeader)
		if proof == "" {
			t.Fatal("a SigV4 request to an AgentCore gateway carried no proof")
		}
		cred := decodeProof(t, proof).Query().Get("X-Amz-Credential")
		if !strings.HasPrefix(cred, "AKIDSNAPSHOT/") {
			t.Fatalf("proof credential %q is not the call's", cred)
		}
		auth := r.Header.Get("Authorization")
		if !strings.Contains(auth, "Credential=AKIDSNAPSHOT/") || !strings.Contains(auth, stsProofHeader) {
			t.Fatalf("outer signature %q must use the same key and cover the proof header", auth)
		}
		if r.Header.Get(stsProofGatewayHdr) != "" {
			t.Fatal("the gateway id header must not be sent")
		}
	}
}

func TestNoProofOffAgentCoreOrUnderOAuth(t *testing.T) {
	doer := &capturingDoer{}
	a := &app{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, now: time.Now, httpClient: doer, credentials: staticCreds()}
	cfg := defaultEffective(globalFlags{url: "https://mcp.example.com/mcp", region: "eu-west-1"})
	c, err := a.newMCPClient(context.Background(), cfg, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.rpc(context.Background(), jsonRPCRequest{JSONRPC: "2.0", ID: 1, Method: "ping"}, true); err != nil {
		t.Fatal(err)
	}
	if doer.reqs[0].Header.Get(stsProofHeader) != "" || doer.reqs[0].Header.Get("Authorization") == "" {
		t.Fatal("a custom domain must get a SigV4 call and no proof")
	}
	bearer := &mcpClient{httpClient: doer, url: "https://gw-abc.gateway.bedrock-agentcore.eu-west-1.amazonaws.com/mcp", bearer: "tok"}
	if _, err := bearer.rpc(context.Background(), jsonRPCRequest{JSONRPC: "2.0", ID: 1, Method: "ping"}, true); err != nil {
		t.Fatal(err)
	}
	last := doer.reqs[len(doer.reqs)-1]
	if last.Header.Get("Authorization") != "Bearer tok" || last.Header.Get(stsProofHeader) != "" {
		t.Fatalf("OAuth request headers %v", last.Header)
	}
}
