package gitctx

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Kesab2909/ratchet/internal/ingest"
	"github.com/Kesab2909/ratchet/internal/model"
)

// DefaultBaselinePath is the canonical repository-relative path to Ratchet's baseline.
const DefaultBaselinePath = ".github/ratchet/baseline.json"

// BaselineState describes the lifecycle state of the target-branch baseline.
type BaselineState string

const (
	BaselineStatePresent   BaselineState = "present"
	BaselineStateBootstrap BaselineState = "bootstrap"
	BaselineStateDeleted   BaselineState = "deleted"
)

var (
	ErrBaselineDeleted          = errors.New("baseline was deleted from target branch")
	ErrShallowHistoryTamperRisk = errors.New("shallow clone cannot verify baseline history")
)

// BootstrapCheckOptions configures Invariant 9 baseline lifecycle inspection.
type BootstrapCheckOptions struct {
	TargetRef             string
	BaselinePath          string
	RatchetInitializedEnv string
	AllowShallowBootstrap bool
}

// BootstrapStatus reports the resolved baseline lifecycle state and diagnostic metadata.
type BootstrapStatus struct {
	State                 BaselineState
	BaselinePath          string
	TargetRef             string
	LastHistoricalCommit  string
	TriggeredByEnvSignal  bool
	EffectiveModeOverride *model.Mode
	Reason                string
}

// CheckBaselineLifecycle inspects opts.TargetRef and its Git history to distinguish:
//   - BaselineStatePresent: baseline exists as a blob at TargetRef.
//   - BaselineStateBootstrap: no baseline has ever existed on TargetRef (shadow mode).
//   - BaselineStateDeleted: baseline previously existed or RATCHET_INITIALIZED is set (fail closed).
func (r *Repo) CheckBaselineLifecycle(ctx context.Context, opts BootstrapCheckOptions) (BootstrapStatus, error) {
	if err := ValidateGitRef(opts.TargetRef); err != nil {
		return BootstrapStatus{}, err
	}

	rawPath := opts.BaselinePath
	if rawPath == "" {
		rawPath = DefaultBaselinePath
	}
	baselinePath, err := ingest.SanitizeArtifactPath(rawPath)
	if err != nil {
		return BootstrapStatus{}, err
	}

	spec := opts.TargetRef + ":" + baselinePath
	if typeOut, err := r.runGit(ctx, "cat-file", "-t", spec); err == nil {
		objType := strings.TrimSpace(string(typeOut))
		if objType == "blob" {
			return BootstrapStatus{
				State:        BaselineStatePresent,
				BaselinePath: baselinePath,
				TargetRef:    opts.TargetRef,
				Reason:       "baseline present on target branch",
			}, nil
		}
		return BootstrapStatus{
			State:        BaselineStateDeleted,
			BaselinePath: baselinePath,
			TargetRef:    opts.TargetRef,
			Reason:       fmt.Sprintf("baseline path %s on %s is %q, expected blob", baselinePath, opts.TargetRef, objType),
		}, fmt.Errorf("%w: %s on %s has git object type %q, expected blob", ErrBaselineDeleted, baselinePath, opts.TargetRef, objType)
	}

	// Baseline is missing at TargetRef. Inspect target-branch history.
	logOut, err := r.runGit(ctx, "log", "-n", "1", "--format=%H", opts.TargetRef, "--", baselinePath)
	if err != nil {
		return BootstrapStatus{}, fmt.Errorf("%w: git log failed: %v", ErrGitCommandFailed, err)
	}
	lastCommit := strings.TrimSpace(string(logOut))
	if lastCommit != "" {
		return BootstrapStatus{
			State:                BaselineStateDeleted,
			BaselinePath:         baselinePath,
			TargetRef:            opts.TargetRef,
			LastHistoricalCommit: lastCommit,
			Reason:               fmt.Sprintf("baseline previously existed on %s at commit %s and was deleted", opts.TargetRef, lastCommit),
		}, fmt.Errorf("%w: %s was deleted from %s (last seen in %s)", ErrBaselineDeleted, baselinePath, opts.TargetRef, lastCommit)
	}

	// Secondary signal: RATCHET_INITIALIZED env/repo variable.
	envVal := strings.TrimSpace(opts.RatchetInitializedEnv)
	if strings.EqualFold(envVal, "true") || envVal == "1" {
		return BootstrapStatus{
			State:                BaselineStateDeleted,
			BaselinePath:         baselinePath,
			TargetRef:            opts.TargetRef,
			TriggeredByEnvSignal: true,
			Reason:               "RATCHET_INITIALIZED is set but baseline is missing on target branch",
		}, fmt.Errorf("%w: RATCHET_INITIALIZED is true but %s is missing on %s", ErrBaselineDeleted, baselinePath, opts.TargetRef)
	}

	// Shallow clone guard: shallow history cannot prove baseline never existed.
	shallowOut, err := r.runGit(ctx, "rev-parse", "--is-shallow-repository")
	if err != nil {
		return BootstrapStatus{}, fmt.Errorf("%w: git rev-parse --is-shallow-repository failed: %v", ErrGitCommandFailed, err)
	}
	if strings.TrimSpace(string(shallowOut)) == "true" && !opts.AllowShallowBootstrap {
		return BootstrapStatus{}, fmt.Errorf(
			"%w: shallow clone cannot verify baseline history for %s on %s",
			ErrShallowHistoryTamperRisk,
			baselinePath,
			opts.TargetRef,
		)
	}

	shadow := model.ModeShadow
	return BootstrapStatus{
		State:                 BaselineStateBootstrap,
		BaselinePath:          baselinePath,
		TargetRef:             opts.TargetRef,
		EffectiveModeOverride: &shadow,
		Reason:                "no baseline history on target branch; running in bootstrap shadow mode",
	}, nil
}
