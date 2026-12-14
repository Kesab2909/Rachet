package rules

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

func r001RuleDescriptor() sarifRuleItem {
	return sarifRuleItem{
		ID:   "R001",
		Name: "OIDC_MUTABLE_SUB",
		ShortDescription: sarifText{
			Text: "GitHub Actions OIDC trust policy uses mutable sub or omits numeric repository_id/repository_owner_id, or AWS credentials step omits role-session-name.",
		},
		FullDescription: sarifText{
			Text: "IAM trust policies federating GitHub Actions OIDC (token.actions.githubusercontent.com) should bind immutable numeric repository_id or repository_owner_id claims rather than relying solely on mutable sub/StringLike patterns. Workflow steps using aws-actions/configure-aws-credentials should set an explicit role-session-name for auditability.",
		},
		Help: sarifText{
			Text: "Add a StringEquals condition for token.actions.githubusercontent.com:repository_id or token.actions.githubusercontent.com:repository_owner_id, and set role-session-name on aws-actions/configure-aws-credentials.",
		},
		DefaultConfiguration: sarifRuleDefault{Level: "error"},
		Properties: map[string]any{
			"security-severity": "8.2",
		},
	}
}

func evaluateR001(repoRoot string) ([]sarifResultItem, error) {
	var results []sarifResultItem

	tfFiles, err := collectWorkspaceFiles(repoRoot, isTerraformFile)
	if err != nil {
		return nil, err
	}
	for _, rel := range tfFiles {
		data, err := readWorkspaceFileBounded(repoRoot, rel)
		if err != nil {
			return nil, err
		}
		results = append(results, checkTerraformOIDC(rel, string(data))...)
	}

	wfFiles, err := collectWorkspaceFiles(repoRoot, isWorkflowFile)
	if err != nil {
		return nil, err
	}
	for _, rel := range wfFiles {
		data, err := readWorkspaceFileBounded(repoRoot, rel)
		if err != nil {
			return nil, err
		}
		results = append(results, checkWorkflowAWSCredentials(rel, data)...)
	}

	return results, nil
}

type hclBlock struct {
	address   string
	kind      string
	startLine int
	body      string
}

func checkTerraformOIDC(relPath, src string) []sarifResultItem {
	blocks := scanTopLevelHCLBlocks(src)
	var results []sarifResultItem

	for _, blk := range blocks {
		if blk.kind != "aws_iam_role" && blk.kind != "aws_iam_policy_document" {
			continue
		}

		lower := strings.ToLower(blk.body)
		hasWebIdentity := strings.Contains(lower, "assumerolewithwebidentity")
		hasGitHubOIDC := strings.Contains(lower, "token.actions.githubusercontent.com")
		if !hasWebIdentity && !hasGitHubOIDC {
			continue
		}

		// Require GitHub OIDC context if only AssumeRoleWithWebIdentity was matched.
		if !hasGitHubOIDC {
			continue
		}

		hasImmutableID := strings.Contains(lower, "token.actions.githubusercontent.com:repository_id") ||
			strings.Contains(lower, "token.actions.githubusercontent.com:repository_owner_id")
		usesStringLike := strings.Contains(lower, "stringlike")
		usesSub := strings.Contains(lower, "token.actions.githubusercontent.com:sub")

		if (usesStringLike && usesSub) || (usesSub && !hasImmutableID) || !hasImmutableID {
			line := findMatchingLineInBlock(blk.body, blk.startLine, "stringlike", "token.actions.githubusercontent.com:sub", "token.actions.githubusercontent.com", "assumerolewithwebidentity")
			msg := fmt.Sprintf("GitHub OIDC trust policy in %s uses mutable sub/StringLike or lacks numeric repository_id/repository_owner_id constraint", blk.address)
			results = append(results, sarifResultItem{
				RuleID:  "R001",
				Level:   "error",
				Message: sarifText{Text: msg},
				Locations: []sarifLocationItem{
					{
						PhysicalLocation: sarifPhysicalItem{
							ArtifactLocation: sarifArtifactItem{URI: relPath},
							Region: sarifRegionItem{
								StartLine: line,
								Snippet:   &sarifText{Text: blk.body},
							},
						},
						LogicalLocations: []sarifLogicalItem{
							{FullyQualifiedName: blk.address},
						},
					},
				},
			})
		}
	}

	return results
}

func scanTopLevelHCLBlocks(src string) []hclBlock {
	var blocks []hclBlock
	n := len(src)
	line := 1
	depth := 0

	inString := false
	inLineComment := false
	inBlockComment := false

	blockActive := false
	blockAddr := ""
	blockKind := ""
	blockStartLine := 0
	blockStartOffset := 0
	lineStartOffset := 0

	for i := 0; i < n; i++ {
		ch := src[i]

		if inLineComment {
			if ch == '\n' {
				inLineComment = false
				line++
				lineStartOffset = i + 1
			}
			continue
		}
		if inBlockComment {
			if ch == '\n' {
				line++
				lineStartOffset = i + 1
			} else if ch == '*' && i+1 < n && src[i+1] == '/' {
				inBlockComment = false
				i++
			}
			continue
		}
		if inString {
			if ch == '\\' && i+1 < n {
				if src[i+1] == '\n' {
					line++
					lineStartOffset = i + 2
				}
				i++
				continue
			}
			if ch == '\n' {
				line++
				lineStartOffset = i + 1
			} else if ch == '"' {
				inString = false
			}
			continue
		}

		switch ch {
		case '#':
			inLineComment = true
		case '/':
			if i+1 < n && src[i+1] == '/' {
				inLineComment = true
				i++
			} else if i+1 < n && src[i+1] == '*' {
				inBlockComment = true
				i++
			}
		case '"':
			inString = true
		case '\n':
			line++
			lineStartOffset = i + 1
		case '{':
			if depth == 0 {
				header := strings.TrimSpace(src[lineStartOffset:i])
				if addr, kind, ok := parseOIDCHCLHeader(header); ok {
					blockActive = true
					blockAddr = addr
					blockKind = kind
					blockStartLine = line
					blockStartOffset = lineStartOffset
				}
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
				if depth == 0 && blockActive {
					blocks = append(blocks, hclBlock{
						address:   blockAddr,
						kind:      blockKind,
						startLine: blockStartLine,
						body:      src[blockStartOffset : i+1],
					})
					blockActive = false
				}
			}
		}
	}

	return blocks
}

func parseOIDCHCLHeader(header string) (address, kind string, ok bool) {
	tokens := splitHeaderTokens(header)
	if len(tokens) < 3 {
		return "", "", false
	}
	switch tokens[0] {
	case "resource":
		if tokens[1] == "aws_iam_role" && tokens[2] != "" {
			return "aws_iam_role." + tokens[2], "aws_iam_role", true
		}
	case "data":
		if tokens[1] == "aws_iam_policy_document" && tokens[2] != "" {
			return "data.aws_iam_policy_document." + tokens[2], "aws_iam_policy_document", true
		}
	}
	return "", "", false
}

func splitHeaderTokens(s string) []string {
	var tokens []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r') {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == '"' {
			i++
			start := i
			for i < len(s) && s[i] != '"' {
				i++
			}
			tokens = append(tokens, s[start:i])
			if i < len(s) {
				i++
			}
			continue
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' {
			i++
		}
		tokens = append(tokens, s[start:i])
	}
	return tokens
}

func findMatchingLineInBlock(body string, startLine int, needles ...string) int {
	lines := strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	for _, needle := range needles {
		for idx, l := range lines {
			if strings.Contains(strings.ToLower(l), needle) {
				return startLine + idx
			}
		}
	}
	return startLine
}

func checkWorkflowAWSCredentials(relPath string, data []byte) []sarifResultItem {
	root, ok := parseWorkflowRootMapping(data)
	if !ok {
		return nil
	}

	jobsNode := mappingLookup(root, "jobs")
	if jobsNode == nil || jobsNode.Kind != yaml.MappingNode {
		return nil
	}

	var results []sarifResultItem
	for i := 0; i+1 < len(jobsNode.Content); i += 2 {
		jobID := sanitizeRuleToken(jobsNode.Content[i].Value)
		jobVal := jobsNode.Content[i+1]
		if jobID == "" || jobVal.Kind != yaml.MappingNode {
			continue
		}

		stepsNode := mappingLookup(jobVal, "steps")
		if stepsNode == nil || stepsNode.Kind != yaml.SequenceNode {
			continue
		}

		for idx, stepNode := range stepsNode.Content {
			if stepNode.Kind != yaml.MappingNode {
				continue
			}
			usesVal := scalarLookup(stepNode, "uses")
			if stripUsesRef(usesVal) != "aws-actions/configure-aws-credentials" {
				continue
			}

			withNode := mappingLookup(stepNode, "with")
			sessionName := ""
			if withNode != nil && withNode.Kind == yaml.MappingNode {
				sessionName = strings.TrimSpace(scalarLookup(withNode, "role-session-name"))
			}
			if sessionName != "" {
				continue
			}

			stepKey := stepKeyFromNode(stepNode, idx)
			logical := fmt.Sprintf("jobs.%s.steps[%s]", jobID, stepKey)
			snippet, _ := yaml.Marshal(stepNode)

			results = append(results, sarifResultItem{
				RuleID:  "R001",
				Level:   "error",
				Message: sarifText{Text: "aws-actions/configure-aws-credentials step is missing explicit role-session-name"},
				Locations: []sarifLocationItem{
					{
						PhysicalLocation: sarifPhysicalItem{
							ArtifactLocation: sarifArtifactItem{URI: relPath},
							Region: sarifRegionItem{
								StartLine: stepNode.Line,
								Snippet:   &sarifText{Text: string(snippet)},
							},
						},
						LogicalLocations: []sarifLogicalItem{
							{FullyQualifiedName: logical},
						},
					},
				},
			})
		}
	}

	return results
}

func parseWorkflowRootMapping(data []byte) (*yaml.Node, bool) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, false
	}
	root := &doc
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	if root.Kind != yaml.MappingNode {
		return nil, false
	}
	return root, true
}

func mappingLookup(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func scalarLookup(m *yaml.Node, key string) string {
	n := mappingLookup(m, key)
	if n != nil && n.Kind == yaml.ScalarNode {
		return n.Value
	}
	return ""
}

func stripUsesRef(uses string) string {
	trimmed := strings.TrimSpace(uses)
	if strings.HasPrefix(trimmed, "docker://") {
		return trimmed
	}
	if idx := strings.IndexByte(trimmed, '@'); idx > 0 {
		return trimmed[:idx]
	}
	return trimmed
}

func stepKeyFromNode(stepNode *yaml.Node, index int) string {
	if id := sanitizeRuleToken(scalarLookup(stepNode, "id")); id != "" {
		return id
	}
	if name := sanitizeRuleToken(scalarLookup(stepNode, "name")); name != "" {
		return name
	}
	if uses := sanitizeRuleToken(stripUsesRef(scalarLookup(stepNode, "uses"))); uses != "" {
		return uses
	}
	return fmt.Sprintf("index:%d", index)
}

func sanitizeRuleToken(s string) string {
	var b strings.Builder
	pendingSpace := false
	for _, r := range s {
		if r == '|' || r < 0x20 || r == 0x7f {
			continue
		}
		if r == ' ' || r == '\t' {
			if b.Len() > 0 {
				pendingSpace = true
			}
			continue
		}
		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
