package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

// The STS proof lets the gateway learn which IAM Identity Center session
// signed a SigV4 call: a presigned sts:GetCallerIdentity URL the gateway
// replays, made from the same credentials as the call it rides on. It lives
// 900 s because the gateway verifies it after the tool returns.
const (
	stsProofHeader      = "x-boris-sts-proof"
	stsProofGatewayHdr  = "x-boris-gateway-id"
	stsProofVersion     = "v1."
	stsProofMaxBytes    = 6144
	stsProofExpiresSecs = "900"
)

// agentCoreGateway is the gateway id and region from an AgentCore gateway
// host, <id>.gateway.bedrock-agentcore.<region>.amazonaws.com. ok is false for
// any other host, such as a custom domain in front of the gateway.
func agentCoreGateway(rawURL string) (id, region string, ok bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" {
		return "", "", false
	}
	labels := strings.Split(strings.ToLower(u.Hostname()), ".")
	if len(labels) != 6 || labels[0] == "" || labels[1] != "gateway" || labels[2] != "bedrock-agentcore" ||
		labels[3] == "" || labels[4] != "amazonaws" || labels[5] != "com" {
		return "", "", false
	}
	return labels[0], labels[3], true
}

// stsProof builds the header value: "v1." and the base64url (unpadded)
// presigned URL. The gateway id is signed but not sent; the verifier supplies
// it when it replays the URL, which binds the proof to one gateway.
func stsProof(ctx context.Context, creds aws.Credentials, gatewayID, region string, now time.Time) (string, error) {
	endpoint := "https://sts." + region + ".amazonaws.com/"
	q := url.Values{}
	q.Set("Action", "GetCallerIdentity")
	q.Set("Version", "2011-06-15")
	q.Set("X-Amz-Expires", stsProofExpiresSecs)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set(stsProofGatewayHdr, gatewayID)
	// The empty-body hash: a GET has no payload to commit to.
	const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	signed, _, err := v4.NewSigner().PresignHTTP(ctx, creds, req, emptySHA256, "sts", region, now)
	if err != nil {
		return "", err
	}
	value := stsProofVersion + base64.RawURLEncoding.EncodeToString([]byte(signed))
	if len(value) > stsProofMaxBytes {
		return "", fmt.Errorf("the %s header would be %d bytes, over its %d-byte limit; the AWS session token is unusually long", stsProofHeader, len(value), stsProofMaxBytes)
	}
	return value, nil
}
