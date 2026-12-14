package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Kesab2909/ratchet/internal/buildinfo"
)

const (
	exitOK       = 0
	exitFailGate = 4
)

type subcommandSpec struct {
	name        string
	description string
}

var canonicalSubcommands = []subcommandSpec{
	{name: "check", description: "Evaluate repository changes against security policy and baseline"},
	{name: "baseline", description: "Manage and inspect security baseline snapshots"},
	{name: "tighten", description: "Ratchet policy thresholds toward stricter enforcement"},
	{name: "rebase", description: "Rebase baseline entries across repository history"},
	{name: "migrate", description: "Migrate policy and baseline schemas to newer versions"},
	{name: "evidence", description: "Generate and inspect signed pre-merge evidence bundles"},
	{name: "explain", description: "Explain policy decisions, rules, and findings"},
	{name: "doctor", description: "Run pre-flight repository, governance, and scanner diagnostics"},
}

var subcommandRegistry = buildSubcommandRegistry()

func buildSubcommandRegistry() map[string]subcommandSpec {
	reg := make(map[string]subcommandSpec, len(canonicalSubcommands))
	for _, spec := range canonicalSubcommands {
		reg[spec.name] = spec
	}
	return reg
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}

	if err := validateArgs(args); err != nil {
		fmt.Fprintf(stderr, "error: %s\n", err.Error())
		return exitFailGate
	}

	if len(args) == 0 {
		fmt.Fprintln(stderr, "error: missing subcommand; run 'ratchet help' for usage")
		return exitFailGate
	}

	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "version", "--version":
		return runVersion(rest, stdout, stderr)
	case "help", "--help", "-h":
		return runHelp(rest, stdout, stderr)
	case "check":
		return int(runCheck(rest, stdout, stderr))
	case "baseline":
		return int(runBaseline(rest, stdout, stderr))
	case "tighten":
		return int(runTighten(rest, stdout, stderr))
	case "rebase":
		return int(runRebase(rest, stdout, stderr))
	case "migrate":
		return int(runMigrate(rest, stdout, stderr))
	case "evidence":
		return int(runEvidence(rest, stdout, stderr))
	case "explain":
		return int(runExplain(rest, stdout, stderr))
	case "doctor":
		return int(runDoctor(rest, stdout, stderr))
	}

	if strings.HasPrefix(cmd, "-") {
		fmt.Fprintf(stderr, "error: unknown or malformed flag %q; run 'ratchet help' for usage\n", cmd)
		return exitFailGate
	}

	fmt.Fprintf(stderr, "error: unknown subcommand %q; run 'ratchet help' for usage\n", cmd)
	return exitFailGate
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	jsonOutput := false
	for _, arg := range args {
		switch arg {
		case "--json":
			if jsonOutput {
				fmt.Fprintln(stderr, "error: duplicate --json flag on version command")
				return exitFailGate
			}
			jsonOutput = true
		default:
			if strings.HasPrefix(arg, "-") {
				fmt.Fprintf(stderr, "error: unknown flag %q for version command\n", arg)
			} else {
				fmt.Fprintf(stderr, "error: unexpected argument %q for version command\n", arg)
			}
			return exitFailGate
		}
	}

	info := buildinfo.Current()
	if jsonOutput {
		raw, err := info.JSON()
		if err != nil {
			fmt.Fprintf(stderr, "error: failed to encode version metadata: %v\n", err)
			return exitFailGate
		}
		fmt.Fprintln(stdout, string(raw))
		return exitOK
	}

	fmt.Fprintln(stdout, info.String())
	return exitOK
}

func runHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument %q for help command\n", args[0])
		return exitFailGate
	}

	var b strings.Builder
	b.WriteString("ratchet - single-binary, CI-agnostic pre-merge security gate\n\n")
	b.WriteString("Usage:\n")
	b.WriteString("  ratchet <subcommand> [flags]\n")
	b.WriteString("  ratchet version [--json]\n")
	b.WriteString("  ratchet help\n\n")
	b.WriteString("Subcommands:\n")
	for _, spec := range canonicalSubcommands {
		fmt.Fprintf(&b, "  %-10s %s\n", spec.name, spec.description)
	}
	b.WriteString("\nFlags:\n")
	b.WriteString("  -h, --help      Show help information\n")
	b.WriteString("      --version   Show version information\n")

	fmt.Fprint(stdout, b.String())
	return exitOK
}

// validateArgs rejects any argument containing ASCII control characters (\r, \n, \x00, etc.).
func validateArgs(args []string) error {
	for i, arg := range args {
		for _, r := range arg {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("argument at index %d contains forbidden control character", i)
			}
		}
	}
	return nil
}
