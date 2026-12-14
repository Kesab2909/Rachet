package ingest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// ZizmorExtractor resolves structural GitHub Actions workflow anchors for zizmor findings.
type ZizmorExtractor struct{}

// NewZizmorExtractor returns a new ZizmorExtractor.
func NewZizmorExtractor() *ZizmorExtractor {
	return &ZizmorExtractor{}
}

// ToolName returns the canonical lowercase tool identifier "zizmor".
func (e *ZizmorExtractor) ToolName() string {
	return "zizmor"
}

// ExtractAnchor resolves a line-independent structural anchor for a zizmor finding.
func (e *ZizmorExtractor) ExtractAnchor(ctx AnchorContext) (AnchorResult, bool, error) {
	if ctx.Tool != "zizmor" {
		return AnchorResult{}, false, nil
	}

	for _, loc := range ctx.LogicalLocations {
		if normalized, ok := normalizeZizmorLogicalLocation(loc); ok {
			return AnchorResult{
				Anchor:     normalized,
				WeakAnchor: false,
			}, true, nil
		}
	}

	if ctx.RepoRoot == "" || ctx.File == "" || ctx.Span.StartLine < 1 {
		return AnchorResult{}, false, nil
	}

	data, exists, err := readWorkflowFileBounded(ctx.RepoRoot, ctx.File)
	if err != nil {
		return AnchorResult{}, false, err
	}
	if !exists {
		return AnchorResult{}, false, nil
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return AnchorResult{}, false, nil
	}

	root := &doc
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	if root.Kind != yaml.MappingNode {
		return AnchorResult{}, false, nil
	}

	return matchWorkflowNode(root, ctx.Span.StartLine, ctx.Snippet)
}

func normalizeZizmorLogicalLocation(loc string) (string, bool) {
	cleaned := sanitizeZizmorToken(loc)
	if cleaned == "" {
		return "", false
	}
	if strings.HasPrefix(cleaned, "jobs.") || strings.HasPrefix(cleaned, "workflow:") {
		return cleaned, true
	}
	return "", false
}

func readWorkflowFileBounded(repoRoot, relFile string) ([]byte, bool, error) {
	slashPath := filepath.FromSlash(relFile)
	if !filepath.IsLocal(slashPath) {
		return nil, false, fmt.Errorf("%w: non-local workflow path %q", ErrPathTraversal, relFile)
	}

	absRoot, err := filepath.EvalSymlinks(repoRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}

	target := filepath.Join(absRoot, slashPath)
	if _, err := os.Lstat(target); err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}

	resolvedTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}

	relCheck, err := filepath.Rel(absRoot, resolvedTarget)
	if err != nil || !filepath.IsLocal(relCheck) || relCheck == "." {
		return nil, false, fmt.Errorf("%w: workflow path %q escapes repo root", ErrPathTraversal, relFile)
	}

	data, err := ReadBoundedFile(resolvedTarget, MaxYAMLBytes)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func matchWorkflowNode(root *yaml.Node, startLine int, existingSnippet string) (AnchorResult, bool, error) {
	for i := 0; i+1 < len(root.Content); i += 2 {
		keyNode := root.Content[i]
		valNode := root.Content[i+1]

		entryStart := keyNode.Line
		entryEnd := max(nodeEndLine(keyNode), nodeEndLine(valNode))
		if startLine < entryStart || startLine > entryEnd {
			continue
		}

		if keyNode.Value == "jobs" && valNode.Kind == yaml.MappingNode {
			if res, ok := matchJobNode(valNode, startLine, existingSnippet); ok {
				return res, true, nil
			}
			return AnchorResult{Anchor: "workflow:jobs", WeakAnchor: false}, true, nil
		}

		topKey := sanitizeZizmorToken(keyNode.Value)
		if topKey == "" {
			topKey = "root"
		}
		return AnchorResult{
			Anchor:     "workflow:" + topKey,
			WeakAnchor: false,
		}, true, nil
	}

	if startLine >= root.Line && startLine <= nodeEndLine(root) {
		return AnchorResult{Anchor: "workflow:root", WeakAnchor: false}, true, nil
	}

	return AnchorResult{}, false, nil
}

func matchJobNode(jobsMap *yaml.Node, startLine int, existingSnippet string) (AnchorResult, bool) {
	for i := 0; i+1 < len(jobsMap.Content); i += 2 {
		jobKeyNode := jobsMap.Content[i]
		jobValNode := jobsMap.Content[i+1]

		jobStart := jobKeyNode.Line
		jobEnd := max(nodeEndLine(jobKeyNode), nodeEndLine(jobValNode))
		if startLine < jobStart || startLine > jobEnd {
			continue
		}

		jobID := sanitizeZizmorToken(jobKeyNode.Value)
		if jobID == "" {
			jobID = fmt.Sprintf("job_%d", i/2)
		}

		if jobValNode.Kind == yaml.MappingNode {
			if res, ok := matchJobSteps(jobID, jobValNode, startLine, existingSnippet); ok {
				return res, true
			}
		}

		return AnchorResult{
			Anchor:     "jobs." + jobID,
			WeakAnchor: false,
		}, true
	}
	return AnchorResult{}, false
}

func matchJobSteps(jobID string, jobMap *yaml.Node, startLine int, existingSnippet string) (AnchorResult, bool) {
	for i := 0; i+1 < len(jobMap.Content); i += 2 {
		k := jobMap.Content[i]
		v := jobMap.Content[i+1]
		if k.Value != "steps" || v.Kind != yaml.SequenceNode {
			continue
		}

		for idx, stepNode := range v.Content {
			stepStart := stepNode.Line
			stepEnd := nodeEndLine(stepNode)
			if startLine < stepStart || startLine > stepEnd {
				continue
			}

			stepKey := extractStepKey(stepNode, idx)
			var detailSnippet string
			if existingSnippet == "" {
				if raw, err := yaml.Marshal(stepNode); err == nil {
					detailSnippet = string(raw)
				}
			}

			return AnchorResult{
				Anchor:        fmt.Sprintf("jobs.%s.steps[%s]", jobID, stepKey),
				WeakAnchor:    false,
				DetailSnippet: detailSnippet,
			}, true
		}
	}
	return AnchorResult{}, false
}

func extractStepKey(stepNode *yaml.Node, index int) string {
	if stepNode.Kind != yaml.MappingNode {
		return fmt.Sprintf("index:%d", index)
	}

	var idVal, nameVal, usesVal string
	for i := 0; i+1 < len(stepNode.Content); i += 2 {
		k := stepNode.Content[i].Value
		v := stepNode.Content[i+1]
		if v.Kind != yaml.ScalarNode {
			continue
		}
		switch k {
		case "id":
			if idVal == "" {
				idVal = sanitizeZizmorToken(v.Value)
			}
		case "name":
			if nameVal == "" {
				nameVal = sanitizeZizmorToken(v.Value)
			}
		case "uses":
			if usesVal == "" {
				usesVal = sanitizeZizmorToken(normalizeUsesTarget(v.Value))
			}
		}
	}

	switch {
	case idVal != "":
		return idVal
	case nameVal != "":
		return nameVal
	case usesVal != "":
		return usesVal
	default:
		return fmt.Sprintf("index:%d", index)
	}
}

func normalizeUsesTarget(uses string) string {
	trimmed := strings.TrimSpace(uses)
	if strings.HasPrefix(trimmed, "docker://") {
		return trimmed
	}
	if idx := strings.IndexByte(trimmed, '@'); idx > 0 {
		return trimmed[:idx]
	}
	return trimmed
}

func nodeEndLine(n *yaml.Node) int {
	if n == nil {
		return 0
	}
	maxLine := n.Line
	for _, child := range n.Content {
		if childEnd := nodeEndLine(child); childEnd > maxLine {
			maxLine = childEnd
		}
	}
	return maxLine
}

func sanitizeZizmorToken(s string) string {
	var b strings.Builder
	b.Grow(min(len(s), MaxStringLen))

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
		rLen := utf8.RuneLen(r)
		needSpace := 0
		if pendingSpace {
			needSpace = 1
		}
		if b.Len()+needSpace+rLen > MaxStringLen {
			break
		}
		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
