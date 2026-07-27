package apply

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/config"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/manifest"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/snyk"
)

// Options configures an apply run.
type Options struct {
	Config config.Apply
	Snyk   *snyk.Client
	Stdout io.Writer
}

// Result holds per-run outcome counts.
type Result struct {
	Action          string
	WouldApply      int
	Applied         int
	Skipped         int
	Failed          int
	ProjectsApplied int
}

type projectMutator func(ctx context.Context, orgID, projectID string) error

// Run loads the manifest and performs dry-run or confirmed apply.
func Run(ctx context.Context, opts Options) error {
	if opts.Snyk == nil {
		return fmt.Errorf("apply: snyk client is required")
	}
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}

	m, err := manifest.Read(opts.Config.Input)
	if err != nil {
		return err
	}

	targets := m.ApplyTargetsForAction(opts.Config.Action, opts.Config.Resume)
	if len(targets) == 0 {
		writeSummary(opts.Stdout, opts.Config.Confirm, opts.Config.Action, Result{Action: opts.Config.Action})
		return nil
	}

	if !opts.Config.Confirm {
		result, err := dryRun(ctx, opts, targets)
		writeSummary(opts.Stdout, false, opts.Config.Action, result)
		return err
	}

	var result Result
	var applyErr error
	switch opts.Config.Action {
	case config.ActionDeactivate:
		result, applyErr = mutateTargetProjects(ctx, opts, m, targets, opts.Snyk.DeactivateProject, manifest.StatusDeactivated)
	case config.ActionActivate:
		result, applyErr = mutateTargetProjects(ctx, opts, m, targets, opts.Snyk.ActivateProject, manifest.StatusPending)
	default:
		result, applyErr = deleteTargets(ctx, opts, m, targets)
	}
	result.Action = opts.Config.Action
	writeSummary(opts.Stdout, true, opts.Config.Action, result)
	if applyErr != nil {
		return applyErr
	}
	if result.Failed > 0 {
		return fmt.Errorf("apply: %d target(s) failed", result.Failed)
	}
	return nil
}

func dryRun(ctx context.Context, opts Options, targets []manifest.Target) (Result, error) {
	result := Result{Action: opts.Config.Action, WouldApply: len(targets)}

	switch opts.Config.Action {
	case config.ActionDeactivate, config.ActionActivate:
		verb := "deactivate"
		if opts.Config.Action == config.ActionActivate {
			verb = "activate"
		}
		for _, t := range targets {
			projects, err := opts.Snyk.ListProjectsByTarget(ctx, t.SnykOrgID, t.RemoveTargetID)
			if err != nil {
				return result, fmt.Errorf("apply: list projects %s/%s: %w", t.SnykOrgID, t.RemoveTargetID, err)
			}
			if len(projects) == 0 {
				_, _ = fmt.Fprintf(opts.Stdout, "would skip: org=%s target=%s url=%s (no projects)\n",
					t.SnykOrgID, t.RemoveTargetID, t.URL)
				continue
			}
			for _, p := range projects {
				_, _ = fmt.Fprintf(opts.Stdout, "would %s: org=%s target=%s project=%s url=%s\n",
					verb, t.SnykOrgID, t.RemoveTargetID, p.ID, t.URL)
				result.ProjectsApplied++
			}
		}
	default:
		for _, t := range targets {
			_, _ = fmt.Fprintf(opts.Stdout, "would delete: org=%s target=%s url=%s (keep target=%s)\n",
				t.SnykOrgID, t.RemoveTargetID, t.URL, t.KeepTargetID)
		}
	}

	return result, nil
}

func deleteTargets(
	ctx context.Context,
	opts Options,
	m *manifest.Manifest,
	targets []manifest.Target,
) (Result, error) {
	var result Result

	for _, t := range targets {
		err := opts.Snyk.DeleteTarget(ctx, t.SnykOrgID, t.RemoveTargetID)
		if err == nil {
			now := time.Now().UTC()
			if updErr := m.UpdateTargetStatus(t.SnykOrgID, t.RemoveTargetID, manifest.StatusDeleted, "", &now); updErr != nil {
				return result, updErr
			}
			result.Applied++
		} else if snyk.IsNotFound(err) {
			msg := "target not found"
			if updErr := m.UpdateTargetStatus(t.SnykOrgID, t.RemoveTargetID, manifest.StatusSkipped, msg, nil); updErr != nil {
				return result, updErr
			}
			result.Skipped++
		} else {
			if updErr := m.UpdateTargetStatus(t.SnykOrgID, t.RemoveTargetID, manifest.StatusFailed, err.Error(), nil); updErr != nil {
				return result, updErr
			}
			if writeErr := manifest.Write(opts.Config.Input, m); writeErr != nil {
				return result, writeErr
			}
			result.Failed++
			if opts.Config.FailFast {
				return result, fmt.Errorf("apply: delete %s/%s: %w", t.SnykOrgID, t.RemoveTargetID, err)
			}
			continue
		}

		if err := manifest.Write(opts.Config.Input, m); err != nil {
			return result, err
		}
	}

	return result, nil
}

func mutateTargetProjects(
	ctx context.Context,
	opts Options,
	m *manifest.Manifest,
	targets []manifest.Target,
	mutate projectMutator,
	successStatus manifest.Status,
) (Result, error) {
	var result Result

	for _, t := range targets {
		projects, err := opts.Snyk.ListProjectsByTarget(ctx, t.SnykOrgID, t.RemoveTargetID)
		if err != nil {
			if updErr := m.UpdateTargetStatus(t.SnykOrgID, t.RemoveTargetID, manifest.StatusFailed, err.Error(), nil); updErr != nil {
				return result, updErr
			}
			if writeErr := manifest.Write(opts.Config.Input, m); writeErr != nil {
				return result, writeErr
			}
			result.Failed++
			if opts.Config.FailFast {
				return result, fmt.Errorf("apply: list projects %s/%s: %w", t.SnykOrgID, t.RemoveTargetID, err)
			}
			continue
		}

		if len(projects) == 0 {
			msg := "no projects on target"
			if updErr := m.UpdateTargetStatus(t.SnykOrgID, t.RemoveTargetID, manifest.StatusSkipped, msg, nil); updErr != nil {
				return result, updErr
			}
			result.Skipped++
			if err := manifest.Write(opts.Config.Input, m); err != nil {
				return result, err
			}
			continue
		}

		var targetFailed bool
		var lastErr error
		for _, p := range projects {
			if err := mutate(ctx, t.SnykOrgID, p.ID); err != nil {
				targetFailed = true
				lastErr = err
				if snyk.IsNotFound(err) {
					continue
				}
				break
			}
			result.ProjectsApplied++
		}

		if targetFailed && lastErr != nil && !snyk.IsNotFound(lastErr) {
			if updErr := m.UpdateTargetStatus(t.SnykOrgID, t.RemoveTargetID, manifest.StatusFailed, lastErr.Error(), nil); updErr != nil {
				return result, updErr
			}
			if writeErr := manifest.Write(opts.Config.Input, m); writeErr != nil {
				return result, writeErr
			}
			result.Failed++
			if opts.Config.FailFast {
				return result, fmt.Errorf("apply: project mutation %s/%s: %w", t.SnykOrgID, t.RemoveTargetID, lastErr)
			}
			continue
		}

		var appliedAt *time.Time
		if successStatus != manifest.StatusPending {
			now := time.Now().UTC()
			appliedAt = &now
		}
		if updErr := m.UpdateTargetStatus(t.SnykOrgID, t.RemoveTargetID, successStatus, "", appliedAt); updErr != nil {
			return result, updErr
		}
		result.Applied++
		if err := manifest.Write(opts.Config.Input, m); err != nil {
			return result, err
		}
	}

	return result, nil
}

func writeSummary(w io.Writer, confirm bool, action string, r Result) {
	if !confirm {
		switch action {
		case config.ActionDeactivate:
			_, _ = fmt.Fprintf(w, "apply: dry-run would deactivate %d project(s) across %d target(s)\n",
				r.ProjectsApplied, r.WouldApply)
		case config.ActionActivate:
			_, _ = fmt.Fprintf(w, "apply: dry-run would activate %d project(s) across %d target(s)\n",
				r.ProjectsApplied, r.WouldApply)
		default:
			_, _ = fmt.Fprintf(w, "apply: dry-run would delete %d target(s)\n", r.WouldApply)
		}
		return
	}

	switch action {
	case config.ActionDeactivate:
		_, _ = fmt.Fprintf(w,
			"apply: deactivated=%d skipped=%d failed=%d projects_deactivated=%d\n",
			r.Applied, r.Skipped, r.Failed, r.ProjectsApplied,
		)
	case config.ActionActivate:
		_, _ = fmt.Fprintf(w,
			"apply: activated=%d skipped=%d failed=%d projects_activated=%d\n",
			r.Applied, r.Skipped, r.Failed, r.ProjectsApplied,
		)
	default:
		_, _ = fmt.Fprintf(w,
			"apply: deleted=%d skipped=%d failed=%d\n",
			r.Applied, r.Skipped, r.Failed,
		)
	}
}
