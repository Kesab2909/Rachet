package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"gopkg.in/yaml.v3"

	"github.com/Kesab2909/ratchet/internal/model"
)

// IAMClient abstracts AWS IAM GetRole calls for offline unit testing.
type IAMClient interface {
	GetRole(ctx context.Context, params *iam.GetRoleInput, optFns ...func(*iam.Options)) (*iam.GetRoleOutput, error)
}

// S3Client abstracts AWS S3 PutObject calls for offline unit testing.
type S3Client interface {
	PutObject(ctx context.Context, params *s3.PutObjectInput, optFns ...func(*s3.Options)) (*s3.PutObjectOutput, error)
}

// Options configures live AWS OIDC trust verification and S3 evidence upload.
type Options struct {
	Region          string
	EvidenceBucket  string
	VerifyOIDCRoles []string
	Require         bool
	IsFork          bool
	GitHubEventName string
	RepoRoot        string
	RepoSlug        string
	IAM             IAMClient
	S3              S3Client
}

// VerificationResult captures live AWS OIDC verification findings and status.
type VerificationResult struct {
	CloudStatus   string          `json:"cloud_status"`
	SkipReason    string          `json:"skip_reason,omitempty"`
	CheckedRoles  []string        `json:"checked_roles,omitempty"`
	Findings      []model.Finding `json:"findings,omitempty"`
	EvidenceS3URI string          `json:"evidence_s3_uri,omitempty"`
}

// ResolveClients resolves AWS SDK clients or skips gracefully when offline or on fork PRs.
func ResolveClients(ctx context.Context, opts Options) (IAMClient, S3Client, string, string, error) {
	if opts.IsFork {
		if opts.Require {
			return nil, nil, "failed", "", fmt.Errorf("aws.require is true but fork PR context cannot assume AWS OIDC roles")
		}
		return nil, nil, "skipped", "fork PR context cannot assume AWS OIDC roles", nil
	}

	if opts.IAM != nil || opts.S3 != nil {
		return opts.IAM, opts.S3, "ok", "", nil
	}

	var loadOpts []func(*config.LoadOptions) error
	if strings.TrimSpace(opts.Region) != "" {
		loadOpts = append(loadOpts, config.WithRegion(strings.TrimSpace(opts.Region)))
	}
	cfg, err := config.LoadDefaultConfig(ctx, loadOpts...)
	if err != nil {
		if opts.Require {
			return nil, nil, "failed", "", fmt.Errorf("load AWS config: %w", err)
		}
		return nil, nil, "skipped", fmt.Sprintf("AWS config unavailable: %v", err), nil
	}

	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil || !creds.HasKeys() {
		if opts.Require {
			return nil, nil, "failed", "", fmt.Errorf("AWS credentials unavailable: %v", err)
		}
		return nil, nil, "skipped", "no AWS credentials or OIDC token available", nil
	}

	return iam.NewFromConfig(cfg), s3.NewFromConfig(cfg), "ok", "", nil
}

// VerifyOIDCTrusts inspects configured and workflow-referenced IAM role ARNs via iam:GetRole.
func VerifyOIDCTrusts(ctx context.Context, iamClient IAMClient, opts Options) (VerificationResult, error) {
	roles := collectRoleARNs(opts.VerifyOIDCRoles, opts.RepoRoot)
	if len(roles) == 0 {
		return VerificationResult{CloudStatus: "ok"}, nil
	}
	if iamClient == nil {
		return VerificationResult{CloudStatus: "skipped", SkipReason: "IAM client not configured"}, nil
	}

	res := VerificationResult{
		CloudStatus:  "ok",
		CheckedRoles: roles,
	}

	for _, roleARN := range roles {
		roleName := extractRoleName(roleARN)
		out, err := iamClient.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(roleName)})
		if err != nil {
			if opts.Require {
				return VerificationResult{}, fmt.Errorf("iam:GetRole(%s) failed: %w", roleARN, err)
			}
			f, fErr := buildLiveFinding(roleARN, fmt.Sprintf("Failed to inspect live AWS IAM role %s: %v", roleARN, err))
			if fErr == nil {
				res.Findings = append(res.Findings, f)
			}
			continue
		}
		if out == nil || out.Role == nil || out.Role.AssumeRolePolicyDocument == nil {
			continue
		}

		decoded, err := url.QueryUnescape(aws.ToString(out.Role.AssumeRolePolicyDocument))
		if err != nil {
			decoded = aws.ToString(out.Role.AssumeRolePolicyDocument)
		}

		issues := validateTrustPolicyJSON(decoded)
		for _, issue := range issues {
			f, fErr := buildLiveFinding(roleARN, issue)
			if fErr == nil {
				res.Findings = append(res.Findings, f)
			}
		}
	}

	return res, nil
}

func collectRoleARNs(configured []string, repoRoot string) []string {
	seen := make(map[string]bool)
	add := func(arn string) {
		trimmed := strings.TrimSpace(arn)
		if strings.HasPrefix(trimmed, "arn:aws:iam::") && strings.Contains(trimmed, ":role/") {
			seen[trimmed] = true
		}
	}

	for _, r := range configured {
		add(r)
	}

	if repoRoot != "" {
		wfDir := filepath.Join(repoRoot, ".github", "workflows")
		entries, err := os.ReadDir(wfDir)
		if err == nil {
			for _, ent := range entries {
				if ent.IsDir() {
					continue
				}
				name := strings.ToLower(ent.Name())
				if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
					continue
				}
				raw, err := os.ReadFile(filepath.Join(wfDir, ent.Name()))
				if err != nil {
					continue
				}
				for _, arn := range extractWorkflowRoleARNs(raw) {
					add(arn)
				}
			}
		}
	}

	out := make([]string, 0, len(seen))
	for r := range seen {
		out = append(out, r)
	}
	slices.Sort(out)
	return out
}

func extractWorkflowRoleARNs(raw []byte) []string {
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Uses string         `yaml:"uses"`
				With map[string]any `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		return nil
	}
	var out []string
	for _, job := range wf.Jobs {
		for _, step := range job.Steps {
			if strings.Contains(strings.ToLower(step.Uses), "aws-actions/configure-aws-credentials") {
				if v, ok := step.With["role-to-assume"].(string); ok {
					out = append(out, v)
				}
			}
		}
	}
	return out
}

func extractRoleName(roleARN string) string {
	if idx := strings.LastIndex(roleARN, "/"); idx != -1 && idx+1 < len(roleARN) {
		return roleARN[idx+1:]
	}
	return roleARN
}

type iamPolicyDoc struct {
	Statement json.RawMessage `json:"Statement"`
}

type iamStatement struct {
	Effect    string         `json:"Effect"`
	Principal map[string]any `json:"Principal"`
	Condition map[string]any `json:"Condition"`
}

func validateTrustPolicyJSON(raw string) []string {
	var doc iamPolicyDoc
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return []string{fmt.Sprintf("invalid IAM AssumeRolePolicyDocument JSON: %v", err)}
	}

	var stmts []iamStatement
	trimmed := strings.TrimSpace(string(doc.Statement))
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(doc.Statement, &stmts); err != nil {
			return []string{fmt.Sprintf("invalid IAM Statement array: %v", err)}
		}
	} else if strings.HasPrefix(trimmed, "{") {
		var single iamStatement
		if err := json.Unmarshal(doc.Statement, &single); err != nil {
			return []string{fmt.Sprintf("invalid IAM Statement object: %v", err)}
		}
		stmts = []iamStatement{single}
	}

	var issues []string
	for _, st := range stmts {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		if !hasGitHubOIDCPrincipal(st.Principal) {
			continue
		}

		if !hasAudienceSTS(st.Condition) {
			issues = append(issues, "Live AWS IAM OIDC trust policy is missing StringEquals token.actions.githubusercontent.com:aud = sts.amazonaws.com")
		}
		if reason, ok := validateSubCondition(st.Condition); !ok {
			issues = append(issues, reason)
		}
	}
	return issues
}

func hasGitHubOIDCPrincipal(principal map[string]any) bool {
	if principal == nil {
		return false
	}
	fed, ok := principal["Federated"]
	if !ok {
		return false
	}
	for _, v := range toStringSlice(fed) {
		if strings.Contains(v, "token.actions.githubusercontent.com") {
			return true
		}
	}
	return false
}

func hasAudienceSTS(cond map[string]any) bool {
	for op, rawMap := range cond {
		if !strings.EqualFold(op, "StringEquals") && !strings.EqualFold(op, "ForAllValues:StringEquals") {
			continue
		}
		m, ok := rawMap.(map[string]any)
		if !ok {
			continue
		}
		for k, val := range m {
			if strings.EqualFold(k, "token.actions.githubusercontent.com:aud") {
				for _, s := range toStringSlice(val) {
					if s == "sts.amazonaws.com" {
						return true
					}
				}
			}
		}
	}
	return false
}

func validateSubCondition(cond map[string]any) (string, bool) {
	foundSub := false
	for op, rawMap := range cond {
		if !strings.EqualFold(op, "StringEquals") && !strings.EqualFold(op, "StringLike") &&
			!strings.EqualFold(op, "ForAllValues:StringEquals") && !strings.EqualFold(op, "ForAllValues:StringLike") {
			continue
		}
		m, ok := rawMap.(map[string]any)
		if !ok {
			continue
		}
		for k, val := range m {
			if strings.EqualFold(k, "token.actions.githubusercontent.com:sub") {
				foundSub = true
				for _, sub := range toStringSlice(val) {
					if isUnpinnedSub(sub) {
						return fmt.Sprintf("Live AWS IAM OIDC trust policy allows unpinned or wildcard sub claim %q", sub), false
					}
				}
			}
		}
	}
	if !foundSub {
		return "Live AWS IAM OIDC trust policy is missing token.actions.githubusercontent.com:sub condition", false
	}
	return "", true
}

func isUnpinnedSub(sub string) bool {
	trimmed := strings.TrimSpace(sub)
	if trimmed == "" || trimmed == "*" || trimmed == "repo:*" || trimmed == "repo:*/*" {
		return true
	}
	if strings.HasPrefix(trimmed, "repo:") {
		rest := strings.TrimPrefix(trimmed, "repo:")
		owner, repoPart, ok := strings.Cut(rest, "/")
		if !ok || owner == "" || owner == "*" || repoPart == "" || strings.HasPrefix(repoPart, "*") {
			return true
		}
		return false
	}
	return strings.HasPrefix(trimmed, "*")
}

func toStringSlice(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return x
	default:
		return nil
	}
}

func buildLiveFinding(roleARN, msg string) (model.Finding, error) {
	pk, err := model.NewPrimaryKey("ratchet", "R001-LIVE", ".ratchet.yml", roleARN)
	if err != nil {
		return model.Finding{}, err
	}
	dh := model.ComputeDetailHash(msg)
	return model.Finding{
		Tool:       "ratchet",
		RuleID:     "R001-LIVE",
		File:       ".ratchet.yml",
		Anchor:     roleARN,
		PrimaryKey: pk,
		DetailHash: dh,
		Severity:   model.SeverityHigh,
		Message:    msg,
		Span:       model.SourceSpan{StartLine: 1},
	}, nil
}
