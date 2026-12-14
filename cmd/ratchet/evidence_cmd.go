package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"strings"

	"github.com/Kesab2909/ratchet/internal/evidence"
	"github.com/Kesab2909/ratchet/internal/gitctx"
	"github.com/Kesab2909/ratchet/internal/model"
)

// runEvidence executes `ratchet evidence [flags]`.
func runEvidence(args []string, stdout, stderr io.Writer) model.ExitCode {
	fs := flag.NewFlagSet("evidence", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		monthFlag  string
		targetFlag string
		outFlag    string
		jsonFlag   bool
	)

	fs.StringVar(&monthFlag, "month", "", "evidence month in YYYY-MM format (required)")
	fs.StringVar(&targetFlag, "target", "main", "target branch")
	fs.StringVar(&outFlag, "out", "", "output directory for evidence bundle (required)")
	fs.BoolVar(&jsonFlag, "json", false, "print EvidenceReport JSON to stdout")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printEvidenceUsage(stdout)
			return model.ExitPass
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return model.ExitConfigError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument %q for evidence\n", fs.Arg(0))
		return model.ExitConfigError
	}
	if strings.TrimSpace(monthFlag) == "" {
		fmt.Fprintln(stderr, "error: --month <YYYY-MM> is required")
		return model.ExitConfigError
	}
	if strings.TrimSpace(outFlag) == "" {
		fmt.Fprintln(stderr, "error: --out <dir> is required")
		return model.ExitConfigError
	}
	if err := gitctx.ValidateGitRef(targetFlag); err != nil {
		fmt.Fprintf(stderr, "error: invalid --target %q: %v\n", targetFlag, err)
		return model.ExitConfigError
	}

	ctx := context.Background()
	repo, err := gitctx.OpenRepo(".")
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to open Git repository: %v\n", err)
		return evidence.ExitCodeForError(err)
	}

	targetRef := resolveEvidenceTargetRef(ctx, repo.Root(), targetFlag)
	report, err := evidence.CollectMonthlyEvidence(ctx, repo, targetRef, strings.TrimSpace(monthFlag))
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to collect monthly evidence: %v\n", err)
		return evidence.ExitCodeForError(err)
	}

	bundle, err := evidence.WriteEvidenceBundle(outFlag, report)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to write evidence bundle: %v\n", err)
		return evidence.ExitCodeForError(err)
	}

	if jsonFlag {
		raw, err := encodeJSONPretty(report)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to encode JSON evidence report: %v\n", err)
			return model.ExitInternalError
		}
		fmt.Fprint(stdout, string(raw))
		return model.ExitPass
	}

	fmt.Fprintf(
		stdout,
		"evidence bundle written: month=%s target=%s json=%s md=%s checksums=%s evidence_hash=%s\n",
		report.Month,
		report.TargetRef,
		bundle.JSONPath,
		bundle.MarkdownPath,
		bundle.ChecksumsPath,
		report.EvidenceHash,
	)
	return model.ExitPass
}

func resolveEvidenceTargetRef(ctx context.Context, repoRoot, targetBranch string) string {
	remoteRef := "origin/" + targetBranch
	cmd := exec.CommandContext(ctx, "git", "-C", repoRoot, "rev-parse", "--verify", remoteRef+"^{commit}")
	if err := cmd.Run(); err == nil {
		return remoteRef
	}
	return targetBranch
}

func printEvidenceUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: ratchet evidence [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --month <YYYY-MM>   Target audit month (required)")
	fmt.Fprintln(w, "  --target <branch>   Target branch (default \"main\")")
	fmt.Fprintln(w, "  --out <dir>         Output directory for evidence bundle (required)")
	fmt.Fprintln(w, "  --json              Print EvidenceReport JSON to stdout")
}
