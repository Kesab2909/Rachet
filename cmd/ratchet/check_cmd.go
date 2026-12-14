package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Kesab2909/ratchet/internal/baseline"
	cloudaws "github.com/Kesab2909/ratchet/internal/cloud/aws"
	"github.com/Kesab2909/ratchet/internal/emit"
	"github.com/Kesab2909/ratchet/internal/engine"
	"github.com/Kesab2909/ratchet/internal/gitctx"
	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
	"github.com/Kesab2909/ratchet/internal/policy"
	"github.com/Kesab2909/ratchet/internal/rules"
)

type multiFlag []string

func (m *multiFlag) String() string {
	return strings.Join(*m, ",")
}

func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

type checkErrorJSON struct {
	ExitCode model.ExitCode `json:"exit_code"`
	Verdict  string         `json:"verdict"`
	Error    string         `json:"error"`
}

// runCheck executes `ratchet check [flags]`.
func runCheck(args []string, stdout, stderr io.Writer) model.ExitCode {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		targetFlag            string
		headFlag              string
		eventFlag             string
		mergeGroupBaseSHAFlag string
		localFlag             bool
		fetchFlag             bool
		scopeFlag             string
		modeFlag              string
		inputsFlag            multiFlag
		toolStatusesFlag      multiFlag
		versionsFlag          multiFlag
		baselinePathFlag      string
		policyPathFlag        string
		waiversPathFlag       string
		migrationMapPathFlag  string
		receiptOutFlag        string
		sarifOutFlag          string
		summaryOutFlag        string
		annotationsFlag       bool
		commentFlag           bool
		prNumberFlag          int
		repoFlag              string
		githubTokenFlag       string
		githubAPIURLFlag      string
		isForkFlag            bool
		prAuthorFlag          string
		actorFlag             string
		runURLFlag            string
		runRulesFlag          bool
		jsonFlag              bool
	)

	fs.StringVar(&targetFlag, "target", "", "target branch (default GITHUB_BASE_REF or \"main\")")
	fs.StringVar(&headFlag, "head", "HEAD", "head Git ref")
	fs.StringVar(&eventFlag, "event", "", "CI event name (default GITHUB_EVENT_NAME or \"pull_request\")")
	fs.StringVar(&mergeGroupBaseSHAFlag, "merge-group-base-sha", "", "base SHA for merge_group events")
	fs.BoolVar(&localFlag, "local", false, "skip remote git fetch and use local refs")
	fs.BoolVar(&fetchFlag, "fetch", false, "fetch target branch from origin before resolving context")
	fs.StringVar(&scopeFlag, "scope", "", "override evaluation scope (changed|full)")
	fs.StringVar(&modeFlag, "mode", "", "override enforcement mode for all tools (shadow|warn|enforce)")
	fs.Var(&inputsFlag, "input", "scanner report input (<tool>=<path>, <tool>:<format>=<path>, or <tool>-json=<path>)")
	fs.Var(&toolStatusesFlag, "tool-status", "explicit scanner status (<tool>=<ok|degraded|failed|skipped>)")
	fs.Var(&versionsFlag, "version", "scanner version metadata (<tool>=<version>)")
	fs.StringVar(&baselinePathFlag, "baseline-path", gitctx.DefaultBaselinePath, "baseline path")
	fs.StringVar(&policyPathFlag, "policy-path", policy.DefaultPolicyPath, "policy path")
	fs.StringVar(&waiversPathFlag, "waivers-path", policy.DefaultWaiversPath, "waivers path")
	fs.StringVar(&migrationMapPathFlag, "migration-map-path", baseline.DefaultMigrationMapPath, "migration map path")
	fs.StringVar(&receiptOutFlag, "receipt-out", "", "path to write JSON receipt")
	fs.StringVar(&sarifOutFlag, "sarif-out", "", "path to write filtered SARIF 2.1.0")
	fs.StringVar(&summaryOutFlag, "summary-out", "", "path to write Markdown step summary")
	fs.BoolVar(&annotationsFlag, "annotations", false, "emit GitHub workflow-command annotations to stdout")
	fs.BoolVar(&commentFlag, "comment", false, "upsert idempotent PR comment via GitHub API")
	fs.IntVar(&prNumberFlag, "pr-number", 0, "pull request number")
	fs.StringVar(&repoFlag, "repo", "", "GitHub repository slug (owner/repo)")
	fs.StringVar(&githubTokenFlag, "github-token", "", "GitHub token for PR comments")
	fs.StringVar(&githubAPIURLFlag, "github-api-url", "", "GitHub REST API base URL")
	fs.BoolVar(&isForkFlag, "is-fork", false, "whether PR originates from a fork")
	fs.StringVar(&prAuthorFlag, "pr-author", "", "pull request author username")
	fs.StringVar(&actorFlag, "actor", "", "CI actor username")
	fs.StringVar(&runURLFlag, "run-url", "", "CI workflow run URL")
	fs.BoolVar(&runRulesFlag, "run-rules", false, "evaluate built-in Ratchet rules pack")
	fs.BoolVar(&jsonFlag, "json", false, "print full JSON receipt to stdout")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printCheckUsage(stdout)
			return model.ExitPass
		}
		return failCheck(stdout, stderr, jsonFlag, model.ExitConfigError, err.Error())
	}
	if fs.NArg() > 0 {
		return failCheck(stdout, stderr, jsonFlag, model.ExitConfigError, fmt.Sprintf("unexpected argument %q for check", fs.Arg(0)))
	}

	targetBranch := strings.TrimSpace(targetFlag)
	if targetBranch == "" {
		targetBranch = strings.TrimSpace(os.Getenv("GITHUB_BASE_REF"))
	}
	if targetBranch == "" {
		targetBranch = "main"
	}

	eventName := strings.TrimSpace(eventFlag)
	if eventName == "" {
		eventName = strings.TrimSpace(os.Getenv("GITHUB_EVENT_NAME"))
	}
	if eventName == "" {
		eventName = "pull_request"
	}

	inputs, err := parseToolInputs(inputsFlag)
	if err != nil {
		return failCheck(stdout, stderr, jsonFlag, model.ExitConfigError, err.Error())
	}
	explicitStatuses, err := parseToolStatuses(toolStatusesFlag)
	if err != nil {
		return failCheck(stdout, stderr, jsonFlag, model.ExitConfigError, err.Error())
	}
	explicitVersions, err := parseVersionFlags(versionsFlag)
	if err != nil {
		return failCheck(stdout, stderr, jsonFlag, model.ExitConfigError, err.Error())
	}

	var modeOverride *model.Mode
	if strings.TrimSpace(modeFlag) != "" {
		m, err := model.ParseMode(strings.TrimSpace(modeFlag))
		if err != nil {
			return failCheck(stdout, stderr, jsonFlag, model.ExitConfigError, fmt.Sprintf("invalid --mode %q: %v", modeFlag, err))
		}
		modeOverride = &m
	}

	var scopeOverride model.Scope
	if strings.TrimSpace(scopeFlag) != "" {
		sc, err := model.ParseScope(strings.TrimSpace(scopeFlag))
		if err != nil {
			return failCheck(stdout, stderr, jsonFlag, model.ExitConfigError, fmt.Sprintf("invalid --scope %q: %v", scopeFlag, err))
		}
		scopeOverride = sc
	}

	ctx := context.Background()
	repo, err := gitctx.OpenRepo(".")
	if err != nil {
		return failCheck(stdout, stderr, jsonFlag, gitctx.ExitCodeForError(err), fmt.Sprintf("failed to open Git repository: %v", err))
	}

	if fetchFlag && !localFlag {
		if err := repo.FetchTarget(ctx, "origin", targetBranch); err != nil {
			return failCheck(stdout, stderr, jsonFlag, gitctx.ExitCodeForError(err), fmt.Sprintf("failed to fetch target branch %q: %v", targetBranch, err))
		}
	}

	gitCtx, err := repo.ResolveContext(ctx, targetBranch, headFlag, eventName, mergeGroupBaseSHAFlag)
	if err != nil {
		return failCheck(stdout, stderr, jsonFlag, gitctx.ExitCodeForError(err), fmt.Sprintf("failed to resolve Git context: %v", err))
	}

	// Read .ratchet.yml exclusively from TargetRef (never from PR working tree).
	rawPolicy, policyExists, err := repo.ReadFileAtRef(ctx, gitCtx.TargetRef, policyPathFlag, ingest.MaxYAMLBytes)
	if err != nil {
		return failCheck(stdout, stderr, jsonFlag, policy.ExitCodeForError(err), fmt.Sprintf("failed to read target policy %q at %s: %v", policyPathFlag, gitCtx.TargetRef, err))
	}
	pol := policy.DefaultPolicy()
	if policyExists {
		pol, err = policy.ParsePolicy(rawPolicy)
		if err != nil {
			return failCheck(stdout, stderr, jsonFlag, policy.ExitCodeForError(err), fmt.Sprintf("invalid target policy %q at %s: %v", policyPathFlag, gitCtx.TargetRef, err))
		}
	}

	if modeOverride != nil {
		pol.DefaultMode = *modeOverride
		for toolName, tp := range pol.Tools {
			tp.Mode = *modeOverride
			tp.WarnFrom = ""
			tp.EnforceFrom = ""
			pol.Tools[toolName] = tp
		}
	}

	limits, err := pol.ResolvedLimits()
	if err != nil {
		return failCheck(stdout, stderr, jsonFlag, model.ExitConfigError, fmt.Sprintf("invalid policy limits: %v", err))
	}

	// Invariant 9: Baseline lifecycle & anti-deletion guard.
	bootstrapStatus, err := repo.CheckBaselineLifecycle(ctx, gitctx.BootstrapCheckOptions{
		TargetRef:             gitCtx.TargetRef,
		BaselinePath:          baselinePathFlag,
		RatchetInitializedEnv: os.Getenv("RATCHET_INITIALIZED"),
	})
	if err != nil || bootstrapStatus.State == gitctx.BaselineStateDeleted {
		code := gitctx.ExitCodeForError(err)
		if code == model.ExitPass || code == model.ExitInternalError {
			code = model.ExitIntegrityFail
		}
		return failCheck(stdout, stderr, jsonFlag, code, fmt.Sprintf("baseline lifecycle check failed: %v", err))
	}

	var (
		targetBaseline    *baseline.BaselineFile
		mergeBaseBaseline *baseline.BaselineFile
		prBaseline        *baseline.BaselineFile
	)

	if bootstrapStatus.State == gitctx.BaselineStatePresent {
		rawTargetBaseline, targetExists, err := repo.ReadFileAtRef(ctx, gitCtx.TargetRef, baselinePathFlag, limits.MaxSARIFBytes)
		if err != nil {
			return failCheck(stdout, stderr, jsonFlag, model.ExitIntegrityFail, fmt.Sprintf("failed to read target baseline: %v", err))
		}
		if !targetExists {
			return failCheck(stdout, stderr, jsonFlag, model.ExitIntegrityFail, fmt.Sprintf("target baseline %q missing at %s", baselinePathFlag, gitCtx.TargetRef))
		}
		parsedTarget, err := baseline.ParseAndVerifyBaseline(rawTargetBaseline, limits.MaxSARIFBytes)
		if err != nil {
			return failCheck(stdout, stderr, jsonFlag, baseline.ExitCodeForError(err), fmt.Sprintf("target baseline verification failed: %v", err))
		}
		targetBaseline = &parsedTarget

		var rawMergeBaseBaseline []byte
		if gitCtx.MergeBaseSHA != "" && gitCtx.MergeBaseSHA != gitCtx.TargetCommitSHA {
			rawMB, mbExists, err := repo.ReadFileAtRef(ctx, gitCtx.MergeBaseSHA, baselinePathFlag, limits.MaxSARIFBytes)
			if err != nil {
				return failCheck(stdout, stderr, jsonFlag, model.ExitIntegrityFail, fmt.Sprintf("failed to read merge-base baseline: %v", err))
			}
			if mbExists {
				parsedMB, err := baseline.ParseAndVerifyBaseline(rawMB, limits.MaxSARIFBytes)
				if err != nil {
					return failCheck(stdout, stderr, jsonFlag, baseline.ExitCodeForError(err), fmt.Sprintf("merge-base baseline verification failed: %v", err))
				}
				mergeBaseBaseline = &parsedMB
				rawMergeBaseBaseline = rawMB
			}
		} else {
			mergeBaseBaseline = targetBaseline
			rawMergeBaseBaseline = rawTargetBaseline
		}

		rawHeadBaseline, headExists, err := repo.ReadFileAtRef(ctx, gitCtx.HeadCommitSHA, baselinePathFlag, limits.MaxSARIFBytes)
		if err != nil {
			return failCheck(stdout, stderr, jsonFlag, model.ExitIntegrityFail, fmt.Sprintf("failed to read HEAD baseline: %v", err))
		}
		if !headExists {
			return failCheck(stdout, stderr, jsonFlag, model.ExitIntegrityFail, fmt.Sprintf("PR deleted required baseline %q", baselinePathFlag))
		}
		if !bytes.Equal(rawHeadBaseline, rawTargetBaseline) && !bytes.Equal(rawHeadBaseline, rawMergeBaseBaseline) {
			parsedPR, err := baseline.ParseAndVerifyBaseline(rawHeadBaseline, limits.MaxSARIFBytes)
			if err != nil {
				return failCheck(stdout, stderr, jsonFlag, baseline.ExitCodeForError(err), fmt.Sprintf("PR baseline verification failed: %v", err))
			}
			prBaseline = &parsedPR
		}
	}

	nowUTC := time.Now().UTC()

	// Read optional waivers.yml and migration-map.json exclusively from TargetRef.
	var targetWaivers *policy.WaiversFile
	rawWaivers, waiversExist, err := repo.ReadFileAtRef(ctx, gitCtx.TargetRef, waiversPathFlag, ingest.MaxYAMLBytes)
	if err != nil {
		return failCheck(stdout, stderr, jsonFlag, model.ExitIntegrityFail, fmt.Sprintf("failed to read target waivers: %v", err))
	}
	if waiversExist {
		parsedWaivers, err := policy.ParseWaivers(rawWaivers, nowUTC)
		if err != nil {
			return failCheck(stdout, stderr, jsonFlag, policy.WaiverExitCodeForError(err), fmt.Sprintf("invalid target waivers: %v", err))
		}
		targetWaivers = &parsedWaivers
	}

	var targetMigrationMap *baseline.MigrationMapFile
	rawMigMap, migMapExists, err := repo.ReadFileAtRef(ctx, gitCtx.TargetRef, migrationMapPathFlag, ingest.MaxYAMLBytes)
	if err != nil {
		return failCheck(stdout, stderr, jsonFlag, model.ExitIntegrityFail, fmt.Sprintf("failed to read target migration map: %v", err))
	}
	if migMapExists {
		parsedMigMap, err := baseline.ParseAndVerifyMigrationMap(rawMigMap, ingest.MaxYAMLBytes)
		if err != nil {
			return failCheck(stdout, stderr, jsonFlag, model.ExitIntegrityFail, fmt.Sprintf("invalid target migration map: %v", err))
		}
		targetMigrationMap = &parsedMigMap
	}

	effectiveScope := pol.Scope
	if scopeOverride != "" {
		effectiveScope = scopeOverride
	}

	renameMap, err := repo.DetectRenames(ctx, gitCtx.TargetCommitSHA, gitCtx.HeadCommitSHA, gitctx.DefaultRenameSimilarityThreshold)
	if err != nil {
		return failCheck(stdout, stderr, jsonFlag, gitctx.ExitCodeForError(err), fmt.Sprintf("rename detection failed: %v", err))
	}

	var headFiles map[string]bool
	if effectiveScope == model.ScopeFull {
		headFiles, err = listHeadFiles(ctx, repo.Root(), gitCtx.HeadCommitSHA)
		if err != nil {
			return failCheck(stdout, stderr, jsonFlag, gitctx.ExitCodeForError(err), fmt.Sprintf("failed to list HEAD files: %v", err))
		}
	}

	toolRuns, err := buildCheckToolRuns(repo.Root(), pol, limits, inputs, explicitStatuses, explicitVersions, runRulesFlag)
	if err != nil {
		return failCheck(stdout, stderr, jsonFlag, model.ExitScannerError, err.Error())
	}

	awsRegion := strings.TrimSpace(os.Getenv("AWS_REGION"))
	if awsRegion == "" {
		awsRegion = pol.AWS.Region
	}
	evidenceBucket := strings.TrimSpace(os.Getenv("RATCHET_EVIDENCE_BUCKET"))
	if evidenceBucket == "" {
		evidenceBucket = pol.AWS.EvidenceBucket
	}
	repoSlug := strings.TrimSpace(repoFlag)
	if repoSlug == "" {
		repoSlug = strings.TrimSpace(os.Getenv("GITHUB_REPOSITORY"))
	}

	var (
		s3Client    cloudaws.S3Client
		cloudStatus string
		cloudNote   string
	)
	if len(pol.AWS.VerifyOIDCRoles) > 0 || evidenceBucket != "" || pol.AWS.Require {
		awsOpts := cloudaws.Options{
			Region:          awsRegion,
			EvidenceBucket:  evidenceBucket,
			VerifyOIDCRoles: pol.AWS.VerifyOIDCRoles,
			Require:         pol.AWS.Require,
			IsFork:          isForkFlag,
			GitHubEventName: eventName,
			RepoRoot:        repo.Root(),
			RepoSlug:        repoSlug,
		}
		iamClient, resolvedS3, st, reason, awsErr := cloudaws.ResolveClients(ctx, awsOpts)
		cloudStatus = st
		cloudNote = reason
		if awsErr != nil {
			return failCheck(stdout, stderr, jsonFlag, model.ExitScannerError, awsErr.Error())
		}
		s3Client = resolvedS3
		if st == "skipped" && reason != "" {
			fmt.Fprintf(stderr, "info: cloud_status=skipped (%s)\n", ingest.SanitizeString(reason, 256))
		}
		if iamClient != nil {
			verifyRes, vErr := cloudaws.VerifyOIDCTrusts(ctx, iamClient, awsOpts)
			if vErr != nil {
				return failCheck(stdout, stderr, jsonFlag, model.ExitScannerError, vErr.Error())
			}
			if len(verifyRes.Findings) > 0 {
				toolRuns = appendToolFindings(toolRuns, "ratchet", verifyRes.Findings)
			}
		}
	}

	suppAudit, err := policy.AuditRepoSuppressions(ctx, repo, gitCtx.TargetCommitSHA, gitCtx.HeadCommitSHA, pol.Suppressions)
	if err != nil {
		return failCheck(stdout, stderr, jsonFlag, gitctx.ExitCodeForError(err), fmt.Sprintf("suppression audit failed: %v", err))
	}

	evalInput := engine.EvaluationInput{
		NowUTC:             nowUTC,
		Scope:              effectiveScope,
		GitContext:         gitCtx,
		Bootstrap:          bootstrapStatus,
		Policy:             pol,
		TargetBaseline:     targetBaseline,
		MergeBaseBaseline:  mergeBaseBaseline,
		PRBaseline:         prBaseline,
		TargetMigrationMap: targetMigrationMap,
		TargetWaivers:      targetWaivers,
		RenameMap:          renameMap,
		HeadFiles:          headFiles,
		ToolRuns:           toolRuns,
		SuppressionAudit:   &suppAudit,
		RunURL:             strings.TrimSpace(runURLFlag),
	}

	receipt, evalErr := engine.Evaluate(evalInput)
	if evalErr != nil {
		fmt.Fprintf(stderr, "error: %s\n", ingest.SanitizeString(evalErr.Error(), 512))
	}

	doc := emit.BuildReceiptDocumentWithContext(receipt, effectiveScope, gitCtx)
	rawReceiptDoc, docEncodeErr := encodeJSONPretty(doc)
	if docEncodeErr != nil {
		return failCheck(stdout, stderr, jsonFlag, model.ExitInternalError, fmt.Sprintf("failed to encode receipt: %v", docEncodeErr))
	}

	var evidenceS3URI string
	if s3Client != nil && evidenceBucket != "" {
		uploadedURI, upErr := cloudaws.UploadReceipt(
			ctx,
			s3Client,
			evidenceBucket,
			repoSlug,
			nowUTC.Format("2006-01"),
			receipt.DecisionHash,
			rawReceiptDoc,
		)
		if upErr != nil {
			if pol.AWS.Require {
				return failCheck(stdout, stderr, jsonFlag, model.ExitScannerError, upErr.Error())
			}
			fmt.Fprintf(stderr, "warning: S3 evidence upload failed: %s\n", ingest.SanitizeString(upErr.Error(), 256))
		} else {
			evidenceS3URI = uploadedURI
		}
	}

	if receiptOutFlag != "" {
		if err := emit.WriteArtifactFile(receiptOutFlag, rawReceiptDoc); err != nil {
			return failCheck(stdout, stderr, jsonFlag, model.ExitInternalError, fmt.Sprintf("failed to write receipt %q: %v", receiptOutFlag, err))
		}
	}

	if sarifOutFlag != "" {
		if err := emit.WriteSARIFFile(sarifOutFlag, receipt); err != nil {
			return failCheck(stdout, stderr, jsonFlag, model.ExitInternalError, fmt.Sprintf("failed to write SARIF %q: %v", sarifOutFlag, err))
		}
	}

	summaryPath := strings.TrimSpace(summaryOutFlag)
	if summaryPath == "" {
		summaryPath = strings.TrimSpace(os.Getenv("GITHUB_STEP_SUMMARY"))
	}
	if summaryPath != "" {
		md := emit.RenderStepSummary(receipt, emit.AnnotationOptions{})
		if err := emit.WriteStepSummaryFile(summaryPath, md); err != nil {
			return failCheck(stdout, stderr, jsonFlag, model.ExitInternalError, fmt.Sprintf("failed to write step summary %q: %v", summaryPath, err))
		}
	}

	if annotationsFlag {
		if _, err := emit.WriteAnnotations(stdout, receipt, emit.AnnotationOptions{}); err != nil {
			return failCheck(stdout, stderr, jsonFlag, model.ExitInternalError, fmt.Sprintf("failed to write annotations: %v", err))
		}
	}

	if commentFlag {
		slug := strings.TrimSpace(repoFlag)
		if slug == "" {
			slug = strings.TrimSpace(os.Getenv("GITHUB_REPOSITORY"))
		}
		var owner, repoName string
		if slug != "" {
			owner, repoName, err = parseRepoSlug(slug)
			if err != nil {
				return failCheck(stdout, stderr, jsonFlag, model.ExitConfigError, err.Error())
			}
		}

		token := strings.TrimSpace(githubTokenFlag)
		if token == "" {
			token = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
		}
		apiURL := strings.TrimSpace(githubAPIURLFlag)
		if apiURL == "" {
			apiURL = strings.TrimSpace(os.Getenv("GITHUB_API_URL"))
		}
		if apiURL == "" {
			apiURL = emit.DefaultGitHubAPIBaseURL
		}
		actor := strings.TrimSpace(actorFlag)
		if actor == "" {
			actor = strings.TrimSpace(os.Getenv("GITHUB_ACTOR"))
		}

		prNum := prNumberFlag
		if prNum == 0 {
			if rawPR := strings.TrimSpace(os.Getenv("GITHUB_PR_NUMBER")); rawPR != "" {
				if n, convErr := strconv.Atoi(rawPR); convErr == nil {
					prNum = n
				}
			}
		}

		body := emit.RenderPRComment(receipt, emit.AnnotationOptions{})
		if _, err := emit.UpsertPRComment(ctx, emit.PRCommentContext{
			APIBaseURL: apiURL,
			RepoOwner:  owner,
			RepoName:   repoName,
			PRNumber:   prNum,
			Token:      token,
			IsFork:     isForkFlag,
			PRAuthor:   prAuthorFlag,
			Actor:      actor,
		}, body); err != nil {
			fmt.Fprintf(stderr, "warning: PR comment upsert failed: %s\n", ingest.SanitizeString(err.Error(), 256))
		}
	}

	if jsonFlag {
		fmt.Fprint(stdout, string(rawReceiptDoc))
	} else if !annotationsFlag {
		extra := ""
		if cloudStatus == "skipped" {
			extra += fmt.Sprintf(" cloud_status=skipped(%s)", cloudNote)
		}
		if evidenceS3URI != "" {
			extra += fmt.Sprintf(" evidence_s3_uri=%s", evidenceS3URI)
		}
		fmt.Fprintf(
			stdout,
			"ratchet check: verdict=%s exit_code=%d blocking=%d new=%d legacy_modified=%d legacy=%d waived=%d decision_hash=%s%s\n",
			receipt.Verdict,
			receipt.ExitCode.Int(),
			receipt.BlockingCount,
			receipt.NewCount,
			receipt.LegacyModifiedCount,
			receipt.LegacyCount,
			receipt.WaivedCount,
			receipt.DecisionHash,
			extra,
		)
	}

	return receipt.ExitCode
}

func buildCheckToolRuns(
	repoRoot string,
	pol policy.Policy,
	limits ingest.Limits,
	inputs []toolInputSpec,
	explicitStatuses map[string]model.ScannerStatus,
	explicitVersions map[string]string,
	runRules bool,
) ([]engine.ToolRunInput, error) {
	baseOpts := ingest.DefaultParseOptions(repoRoot, limits)

	runsByTool := make(map[string]*engine.ToolRunInput)
	ensureRun := func(tool string) *engine.ToolRunInput {
		if r, ok := runsByTool[tool]; ok {
			return r
		}
		r := &engine.ToolRunInput{
			Tool:   tool,
			Status: model.ScannerOK,
		}
		runsByTool[tool] = r
		return r
	}

	for _, inp := range inputs {
		run := ensureRun(inp.ToolOverride)
		inputPath := inp.Path
		if !filepath.IsAbs(inputPath) {
			if _, statErr := os.Stat(inputPath); statErr != nil {
				candidate := filepath.Join(repoRoot, filepath.FromSlash(inputPath))
				if _, candErr := os.Stat(candidate); candErr == nil {
					inputPath = candidate
				}
			}
		}

		data, err := ingest.ReadBoundedFile(inputPath, limits.MaxSARIFBytes)
		if err != nil {
			run.Status = model.ScannerFailed
			run.ErrorDetail = fmt.Sprintf("read %q failed: %v", inp.Path, err)
			continue
		}

		opts := baseOpts
		opts.ToolOverride = inp.ToolOverride
		parsed, err := ingest.ParseAuto(data, inp.Format, opts)
		if err != nil {
			run.Status = model.ScannerFailed
			run.ErrorDetail = fmt.Sprintf("parse %q (%s) failed: %v", inp.Path, inp.Format, err)
			continue
		}

		if run.Version == "" {
			if v, ok := parsed.ScannerVersions[inp.ToolOverride]; ok && strings.TrimSpace(v) != "" {
				run.Version = v
			}
		}
		run.Findings = append(run.Findings, parsed.Findings...)
	}

	ruleCfg := pol.RulePackConfig()
	if runRules && !ruleCfg.AnyEnabled() {
		ruleCfg.R001.Enabled = true
		ruleCfg.R004.Enabled = true
	}
	if ruleCfg.AnyEnabled() {
		run := ensureRun("ratchet")
		sarifBytes, err := rules.EvaluateToSARIF(repoRoot, ruleCfg)
		if err != nil {
			run.Status = model.ScannerFailed
			run.ErrorDetail = fmt.Sprintf("built-in rules evaluation failed: %v", err)
		} else {
			parsedRules, err := ingest.ParseAuto(sarifBytes, "sarif", baseOpts)
			if err != nil {
				run.Status = model.ScannerFailed
				run.ErrorDetail = fmt.Sprintf("built-in rules SARIF parse failed: %v", err)
			} else {
				if v, ok := parsedRules.ScannerVersions["ratchet"]; ok {
					run.Version = v
				}
				run.Findings = append(run.Findings, parsedRules.Findings...)
			}
		}
	}

	for tool, st := range explicitStatuses {
		run := ensureRun(tool)
		run.Status = st
		if st != model.ScannerOK && run.ErrorDetail == "" {
			run.ErrorDetail = fmt.Sprintf("reported status %s via --tool-status", st)
		}
	}

	for tool, ver := range explicitVersions {
		if run, ok := runsByTool[tool]; ok {
			run.Version = ver
		}
	}

	toolNames := make([]string, 0, len(runsByTool))
	for t := range runsByTool {
		toolNames = append(toolNames, t)
	}
	slices.Sort(toolNames)

	out := make([]engine.ToolRunInput, 0, len(toolNames))
	for _, t := range toolNames {
		out = append(out, *runsByTool[t])
	}
	return out, nil
}

func appendToolFindings(runs []engine.ToolRunInput, tool string, findings []model.Finding) []engine.ToolRunInput {
	for i := range runs {
		if runs[i].Tool == tool {
			runs[i].Findings = append(runs[i].Findings, findings...)
			return runs
		}
	}
	return append(runs, engine.ToolRunInput{
		Tool:     tool,
		Status:   model.ScannerOK,
		Findings: findings,
	})
}

func listHeadFiles(ctx context.Context, repoRoot string, headRef string) (map[string]bool, error) {
	if err := gitctx.ValidateGitRef(headRef); err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, "git", "-C", repoRoot, "ls-tree", "-r", "--name-only", "-z", "--", headRef)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: git ls-tree failed: %v (%s)", gitctx.ErrGitCommandFailed, err, strings.TrimSpace(stderr.String()))
	}

	files := make(map[string]bool)
	for _, rawPart := range bytes.Split(out, []byte{0}) {
		if len(rawPart) == 0 {
			continue
		}
		clean, err := ingest.SanitizeArtifactPath(string(rawPart))
		if err != nil {
			return nil, err
		}
		files[clean] = true
	}
	return files, nil
}

func parseToolStatuses(raw []string) (map[string]model.ScannerStatus, error) {
	out := make(map[string]model.ScannerStatus, len(raw))
	for _, item := range raw {
		tool, statusStr, ok := strings.Cut(item, "=")
		if !ok {
			return nil, fmt.Errorf("malformed --tool-status %q: expected <tool>=<status>", item)
		}
		tool = strings.ToLower(strings.TrimSpace(tool))
		statusStr = strings.ToLower(strings.TrimSpace(statusStr))
		if tool == "" || statusStr == "" {
			return nil, fmt.Errorf("malformed --tool-status %q: empty tool or status", item)
		}
		st, err := model.ParseScannerStatus(statusStr)
		if err != nil {
			return nil, fmt.Errorf("invalid --tool-status for %q: %w", tool, err)
		}
		out[tool] = st
	}
	return out, nil
}

func parseRepoSlug(slug string) (string, string, error) {
	owner, name, ok := strings.Cut(strings.TrimSpace(slug), "/")
	if !ok || strings.TrimSpace(owner) == "" || strings.TrimSpace(name) == "" || strings.Contains(name, "/") {
		return "", "", fmt.Errorf("invalid --repo %q: expected <owner>/<repo>", slug)
	}
	return strings.TrimSpace(owner), strings.TrimSpace(name), nil
}

func encodeJSONPretty(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func failCheck(stdout, stderr io.Writer, jsonMode bool, code model.ExitCode, msg string) model.ExitCode {
	cleanMsg := ingest.SanitizeString(msg, 512)
	fmt.Fprintf(stderr, "error: %s\n", cleanMsg)
	if jsonMode && stdout != nil {
		if raw, err := encodeJSONPretty(checkErrorJSON{
			ExitCode: code,
			Verdict:  "block",
			Error:    cleanMsg,
		}); err == nil {
			fmt.Fprint(stdout, string(raw))
		}
	}
	return code
}

func printCheckUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: ratchet check [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --target <branch>          Target branch (default GITHUB_BASE_REF or \"main\")")
	fmt.Fprintln(w, "  --head <ref>               Head ref (default \"HEAD\")")
	fmt.Fprintln(w, "  --event <name>             CI event name (default GITHUB_EVENT_NAME or \"pull_request\")")
	fmt.Fprintln(w, "  --merge-group-base-sha     Base SHA for merge_group events")
	fmt.Fprintln(w, "  --local                    Skip remote git fetch and use local refs")
	fmt.Fprintln(w, "  --fetch                    Fetch target branch from origin before resolving")
	fmt.Fprintln(w, "  --scope <changed|full>     Override evaluation scope")
	fmt.Fprintln(w, "  --mode <shadow|warn|enforce> Override enforcement mode for all tools")
	fmt.Fprintln(w, "  --input <tool=path>        Scanner report input (repeatable)")
	fmt.Fprintln(w, "  --tool-status <tool=st>    Explicit scanner status (repeatable)")
	fmt.Fprintln(w, "  --version <tool=ver>       Scanner version metadata (repeatable)")
	fmt.Fprintln(w, "  --baseline-path <path>     Baseline path (default \".github/ratchet/baseline.json\")")
	fmt.Fprintln(w, "  --policy-path <path>       Policy path (default \".ratchet.yml\")")
	fmt.Fprintln(w, "  --waivers-path <path>      Waivers path (default \".github/ratchet/waivers.yml\")")
	fmt.Fprintln(w, "  --migration-map-path <p>   Migration map path (default \".github/ratchet/migration-map.json\")")
	fmt.Fprintln(w, "  --receipt-out <path>       Write receipt JSON file")
	fmt.Fprintln(w, "  --sarif-out <path>         Write filtered SARIF 2.1.0 file")
	fmt.Fprintln(w, "  --summary-out <path>       Write Markdown step summary (falls back to GITHUB_STEP_SUMMARY)")
	fmt.Fprintln(w, "  --annotations              Write GitHub workflow-command annotations to stdout")
	fmt.Fprintln(w, "  --comment                  Upsert idempotent PR comment via GitHub API")
	fmt.Fprintln(w, "  --json                     Print full receipt JSON to stdout")
}
