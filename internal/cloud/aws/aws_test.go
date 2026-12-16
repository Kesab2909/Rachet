package aws

import (
	"context"
	"io"
	"net/url"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

type mockIAMClient struct {
	policyDoc string
	err       error
}

func (m *mockIAMClient) GetRole(ctx context.Context, params *iam.GetRoleInput, optFns ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	if m.err != nil {
		return nil, m.err
	}
	encoded := url.QueryEscape(m.policyDoc)
	return &iam.GetRoleOutput{
		Role: &iamtypes.Role{
			RoleName:                 params.RoleName,
			AssumeRolePolicyDocument: aws.String(encoded),
		},
	}, nil
}

type mockS3Client struct {
	bucket string
	key    string
	body   string
	err    error
}

func (m *mockS3Client) PutObject(ctx context.Context, params *s3.PutObjectInput, optFns ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	if m.err != nil {
		return nil, m.err
	}
	m.bucket = aws.ToString(params.Bucket)
	m.key = aws.ToString(params.Key)
	raw, _ := io.ReadAll(params.Body)
	m.body = string(raw)
	return &s3.PutObjectOutput{}, nil
}

func TestVerifyOIDCTrustsValidPolicy(t *testing.T) {
	validDoc := `{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" },
      "StringLike": { "token.actions.githubusercontent.com:sub": "repo:Kesab2909/ratchet:*" }
    }
  }]
}`
	res, err := VerifyOIDCTrusts(context.Background(), &mockIAMClient{policyDoc: validDoc}, Options{
		VerifyOIDCRoles: []string{"arn:aws:iam::123456789012:role/ratchet-ci-verifier"},
	})
	if err != nil {
		t.Fatalf("VerifyOIDCTrusts() unexpected error: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings for valid OIDC trust policy, got %+v", res.Findings)
	}
}

func TestVerifyOIDCTrustsRejectsWildcardSubAndMissingAud(t *testing.T) {
	badDoc := `{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringLike": { "token.actions.githubusercontent.com:sub": "*" }
    }
  }]
}`
	res, err := VerifyOIDCTrusts(context.Background(), &mockIAMClient{policyDoc: badDoc}, Options{
		VerifyOIDCRoles: []string{"arn:aws:iam::123456789012:role/ratchet-ci-verifier"},
	})
	if err != nil {
		t.Fatalf("VerifyOIDCTrusts() unexpected error: %v", err)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("expected 2 R001-LIVE findings (missing aud + wildcard sub), got %d: %+v", len(res.Findings), res.Findings)
	}
	for _, f := range res.Findings {
		if f.RuleID != "R001-LIVE" || f.Severity != "high" {
			t.Fatalf("unexpected finding metadata: %+v", f)
		}
	}
}

func TestUploadReceipt(t *testing.T) {
	mock := &mockS3Client{}
	uri, err := UploadReceipt(
		context.Background(),
		mock,
		"ratchet-evidence-123456789012-ap-southeast-2",
		"Kesab2909/ratchet",
		"2026-12",
		"abc123",
		[]byte(`{"verdict":"pass"}`),
	)
	if err != nil {
		t.Fatalf("UploadReceipt() unexpected error: %v", err)
	}
	wantURI := "s3://ratchet-evidence-123456789012-ap-southeast-2/evidence/Kesab2909/ratchet/2026-12/abc123.json"
	if uri != wantURI {
		t.Fatalf("uri = %q, want %q", uri, wantURI)
	}
	if !strings.Contains(mock.body, `"verdict":"pass"`) {
		t.Fatalf("unexpected uploaded body: %q", mock.body)
	}
}

func TestResolveClientsForkSafety(t *testing.T) {
	iamClient, s3Client, status, reason, err := ResolveClients(context.Background(), Options{
		IsFork:          true,
		GitHubEventName: "pull_request",
	})
	if err != nil {
		t.Fatalf("ResolveClients(fork) unexpected error: %v", err)
	}
	if iamClient != nil || s3Client != nil || status != "skipped" || reason == "" {
		t.Fatalf("expected skipped status on fork PR, got status=%q reason=%q", status, reason)
	}
}
