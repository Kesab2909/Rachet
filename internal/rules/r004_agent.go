package rules

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

const r004HonestyDisclaimer = "R004 verifies whether an approved containment action name is configured in the workflow job's step graph and does NOT verify runtime kernel enforcement of that action."

func r004RuleDescriptor() sarifRuleItem {
	return sarifRuleItem{
		ID:   "R004",
		Name: "UNCONTAINED_AI_AGENT",
		ShortDescription: sarifText{
			Text: "Privileged AI coding agent step runs without a configured containment action. " + r004HonestyDisclaimer,
		},
		FullDescription: sarifText{
			Text: "AI coding agent actions executing in workflows with id-token: write or write permissions should be paired with an approved containment action in the job step graph. " + r004HonestyDisclaimer,
		},
		Help: sarifText{
			Text: "Restrict job permissions to read-only or configure an approved containment action from r004.containment in the same job. " + r004HonestyDisclaimer,
		},
		DefaultConfiguration: sarifRuleDefault{Level: "error"},
		Properties: map[string]any{
			"security-severity": "8.5",
		},
	}
}

func evaluateR004(repoRoot string, cfg R004Config) ([]sarifResultItem, error) {
	wfFiles, err := collectWorkspaceFiles(repoRoot, isWorkflowFile)
	if err != nil {
		return nil, err
	}

	allowlist := make(map[string]struct{}, len(cfg.Containment))
	for _, entry := range cfg.Containment {
		norm := strings.ToLower(stripUsesRef(entry))
		if norm != "" && !isNonContainmentSetupAction(norm) {
			allowlist[norm] = struct{}{}
		}
	}

	var results []sarifResultItem
	for _, rel := range wfFiles {
		data, err := readWorkspaceFileBounded(repoRoot, rel)
		if err != nil {
			return nil, err
		}
		results = append(results, checkWorkflowAIAgents(rel, data, allowlist)...)
	}
	return results, nil
}

func checkWorkflowAIAgents(relPath string, data []byte, allowlist map[string]struct{}) []sarifResultItem {
	root, ok := parseWorkflowRootMapping(data)
	if !ok {
		return nil
	}

	workflowPerms := mappingLookup(root, "permissions")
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

		effectivePerms := mappingLookup(jobVal, "permissions")
		if effectivePerms == nil {
			effectivePerms = workflowPerms
		}
		if !permissionsHaveWriteOrIDToken(effectivePerms) {
			continue
		}

		stepsNode := mappingLookup(jobVal, "steps")
		if stepsNode == nil || stepsNode.Kind != yaml.SequenceNode {
			continue
		}

		if jobHasContainmentStep(stepsNode, allowlist) {
			continue
		}

		for idx, stepNode := range stepsNode.Content {
			if stepNode.Kind != yaml.MappingNode {
				continue
			}
			usesTarget := stripUsesRef(scalarLookup(stepNode, "uses"))
			if !isAIAgentAction(usesTarget) {
				continue
			}

			stepKey := stepKeyFromNode(stepNode, idx)
			logical := fmt.Sprintf("jobs.%s.steps[%s]", jobID, stepKey)
			snippet, _ := yaml.Marshal(stepNode)
			msg := fmt.Sprintf(
				"AI agent step %q in job %q runs with write or id-token: write permissions without a configured containment action (%s)",
				usesTarget,
				jobID,
				r004HonestyDisclaimer,
			)

			results = append(results, sarifResultItem{
				RuleID:  "R004",
				Level:   "error",
				Message: sarifText{Text: msg},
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

func permissionsHaveWriteOrIDToken(perms *yaml.Node) bool {
	if perms == nil {
		return false
	}
	if perms.Kind == yaml.ScalarNode {
		return strings.EqualFold(strings.TrimSpace(perms.Value), "write-all")
	}
	if perms.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(perms.Content); i += 2 {
		valNode := perms.Content[i+1]
		if valNode.Kind != yaml.ScalarNode {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(valNode.Value), "write") {
			return true
		}
	}
	return false
}

func jobHasContainmentStep(stepsNode *yaml.Node, allowlist map[string]struct{}) bool {
	if len(allowlist) == 0 {
		return false
	}
	for _, stepNode := range stepsNode.Content {
		if stepNode.Kind != yaml.MappingNode {
			continue
		}
		target := strings.ToLower(stripUsesRef(scalarLookup(stepNode, "uses")))
		if target == "" {
			continue
		}
		if _, ok := allowlist[target]; ok {
			return true
		}
	}
	return false
}

func isNonContainmentSetupAction(norm string) bool {
	switch norm {
	case "actions/checkout",
		"actions/setup-go",
		"actions/setup-node",
		"actions/setup-python",
		"actions/cache",
		"actions/upload-artifact",
		"actions/download-artifact":
		return true
	default:
		return false
	}
}

func isAIAgentAction(usesTarget string) bool {
	lower := strings.ToLower(strings.TrimSpace(usesTarget))
	if lower == "" {
		return false
	}
	switch lower {
	case "anthropics/claude-code-action",
		"google-github-actions/run-gemini-cli",
		"github/copilot-swe-agent",
		"copilot-swe-agent",
		"openai/codex-action":
		return true
	}
	for _, suffix := range []string{
		"/claude-code-action",
		"/run-gemini-cli",
		"/copilot-swe-agent",
		"/codex-action",
	} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}
