package discover

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/config"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/manifest"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/match"
	"github.com/snyk/delete-deactivate-matching-snyk-projects/internal/snyk"
)

const defaultOrgConcurrency = 4

// Options configures a discover run.
type Options struct {
	Config         config.Discover
	Snyk           *snyk.Client
	OrgConcurrency int
	Stderr         io.Writer
}

type orgScanResult struct {
	orgID             string
	orgName           string
	targetsScanned    int
	skippedNoMatchKey int
	skippedMissing    bool
	matches           []manifest.Target
}

type indexedTarget struct {
	target  snyk.Target
	repoKey string
}

// Run executes the discover pipeline and writes the manifest.
func Run(ctx context.Context, opts Options) error {
	if opts.Snyk == nil {
		return fmt.Errorf("discover: snyk client is required")
	}
	if opts.OrgConcurrency <= 0 {
		opts.OrgConcurrency = defaultOrgConcurrency
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}

	orgIDs, orgNames, err := resolveOrgs(ctx, opts.Snyk, opts.Config)
	if err != nil {
		return err
	}
	if len(orgIDs) == 0 {
		return fmt.Errorf("discover: no organizations to scan")
	}

	slog.Info("discover: starting scan",
		"orgs", len(orgIDs),
		"fetch_issues", !opts.Config.SkipIssues,
	)

	results, err := scanOrgs(ctx, opts, orgIDs, orgNames)
	if err != nil {
		return err
	}

	var (
		orgsScanned       int
		orgsSkipped       int
		targetsScanned    int
		skippedNoMatchKey int
		allMatches        []manifest.Target
	)
	for _, r := range results {
		if r.skippedMissing {
			orgsSkipped++
			continue
		}
		slog.Info("discover: org scan complete",
			"org_id", r.orgID,
			"targets_scanned", r.targetsScanned,
			"matches", len(r.matches),
		)
		orgsScanned++
		targetsScanned += r.targetsScanned
		skippedNoMatchKey += r.skippedNoMatchKey
		allMatches = append(allMatches, r.matches...)
	}

	slog.Info("discover: target scan complete",
		"orgs_scanned", orgsScanned,
		"targets_scanned", targetsScanned,
		"duplicate_matches", len(allMatches),
	)

	if len(allMatches) > 0 && !opts.Config.SkipIssues {
		slog.Info("discover: fetching open issues (use --skip-issues to speed up)",
			"matches", len(allMatches),
		)
	}

	for i := range allMatches {
		if !opts.Config.SkipIssues {
			slog.Info("discover: enriching match",
				"progress", fmt.Sprintf("%d/%d", i+1, len(allMatches)),
				"repo_key", allMatches[i].RepoKey,
				"org_id", allMatches[i].SnykOrgID,
			)
		}
		if err := enrichTargetProjects(ctx, opts, &allMatches[i]); err != nil {
			return fmt.Errorf("discover: enrich projects org=%s target=%s: %w",
				allMatches[i].SnykOrgID, allMatches[i].RemoveTargetID, err)
		}
	}

	sort.Slice(allMatches, func(i, j int) bool {
		if allMatches[i].SnykOrgID != allMatches[j].SnykOrgID {
			return allMatches[i].SnykOrgID < allMatches[j].SnykOrgID
		}
		return allMatches[i].RepoKey < allMatches[j].RepoKey
	})

	m := &manifest.Manifest{
		Version:                manifest.CurrentVersion,
		GeneratedAt:            time.Now().UTC(),
		SnykTenant:             opts.Snyk.Tenant,
		Scope:                  opts.Config.Scope,
		SnykGroupID:            opts.Config.SnykGroupID,
		Integration:            opts.Config.Integration,
		SourceIntegration:      opts.Config.SourceIntegration,
		DestinationIntegration: opts.Config.DestinationIntegration,
		Targets:                allMatches,
		Summary: manifest.Summary{
			OrgsScanned:                   orgsScanned,
			OrgsSkippedMissingIntegration: orgsSkipped,
			TargetsScanned:                targetsScanned,
			TargetsSkippedNoMatchKey:      skippedNoMatchKey,
		},
	}
	m.RecomputeSummary()

	if err := manifest.Write(opts.Config.Output, m); err != nil {
		return err
	}

	writeSummary(opts.Stderr, m, opts.Config.Output)
	return nil
}

func resolveOrgs(ctx context.Context, client *snyk.Client, cfg config.Discover) ([]string, map[string]string, error) {
	switch cfg.Scope {
	case config.ScopeOrg:
		names := make(map[string]string, len(cfg.OrgIDs))
		for _, id := range cfg.OrgIDs {
			names[id] = ""
		}
		return cfg.OrgIDs, names, nil
	case config.ScopeGroup:
		orgs, err := client.ListGroupOrgs(ctx, cfg.SnykGroupID)
		if err != nil {
			return nil, nil, err
		}
		ids := make([]string, 0, len(orgs))
		names := make(map[string]string, len(orgs))
		for _, o := range orgs {
			if o.ID == "" {
				continue
			}
			ids = append(ids, o.ID)
			names[o.ID] = strings.TrimSpace(o.Attributes.Name)
		}
		return ids, names, nil
	default:
		return nil, nil, fmt.Errorf("discover: unsupported scope %q", cfg.Scope)
	}
}

func scanOrgs(ctx context.Context, opts Options, orgIDs []string, orgNames map[string]string) ([]orgScanResult, error) {
	sem := make(chan struct{}, opts.OrgConcurrency)
	results := make([]orgScanResult, len(orgIDs))

	var wg sync.WaitGroup
	errCh := make(chan error, 1)

	for i, orgID := range orgIDs {
		wg.Add(1)
		go func(idx int, id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var r orgScanResult
			var err error
			if opts.Config.IsCLIMode() {
				r, err = scanOrgCLI(ctx, opts.Snyk, opts.Config, id, orgNames[id])
			} else {
				r, err = scanOrgSCM(ctx, opts.Snyk, opts.Config, id, orgNames[id])
			}
			if err != nil {
				select {
				case errCh <- fmt.Errorf("discover: org %s: %w", id, err):
				default:
				}
				return
			}
			results[idx] = r
		}(i, orgID)
	}

	wg.Wait()
	select {
	case err := <-errCh:
		return nil, err
	default:
		return results, nil
	}
}

func scanOrgCLI(
	ctx context.Context,
	client *snyk.Client,
	cfg config.Discover,
	orgID, orgName string,
) (orgScanResult, error) {
	integrations, err := client.ListOrgIntegrations(ctx, orgID)
	if err != nil {
		return orgScanResult{}, err
	}
	byType := snyk.IntegrationTypeToID(integrations)

	integrationID, integrationOK := byType[cfg.Integration]
	if !integrationOK {
		slog.Info("discover: skipping org — integration not configured",
			"org_id", orgID,
			"integration", cfg.Integration,
		)
		return orgScanResult{orgID: orgID, orgName: orgName, skippedMissing: true}, nil
	}

	sourceTypes := strings.Split(cfg.SourceTypes(), ",")
	targets, err := client.ListTargets(ctx, orgID, sourceTypes...)
	if err != nil {
		return orgScanResult{}, err
	}

	byKey := make(map[string][]indexedTarget)
	out := orgScanResult{orgID: orgID, orgName: orgName}

	for _, t := range targets {
		if snyk.TargetIntegrationID(t) != integrationID {
			continue
		}
		out.targetsScanned++

		repoKey, ok := match.RepoKeyFromCLI(t.Attributes.DisplayName, t.Attributes.URL)
		if !ok {
			out.skippedNoMatchKey++
			continue
		}

		byKey[repoKey] = append(byKey[repoKey], indexedTarget{
			target:  t,
			repoKey: repoKey,
		})
	}

	for key, group := range byKey {
		if len(group) < 2 {
			continue
		}

		sort.Slice(group, func(i, j int) bool {
			return group[i].target.Attributes.CreatedAt.Before(group[j].target.Attributes.CreatedAt)
		})

		keeper := group[0]
		for _, dup := range group[1:] {
			out.matches = append(out.matches, buildMatch(
				orgID, orgName, key,
				dup, keeper,
				cfg.Integration, integrationID,
				cfg.Integration, integrationID,
			))
		}
	}

	return out, nil
}

func scanOrgSCM(
	ctx context.Context,
	client *snyk.Client,
	cfg config.Discover,
	orgID, orgName string,
) (orgScanResult, error) {
	integrations, err := client.ListOrgIntegrations(ctx, orgID)
	if err != nil {
		return orgScanResult{}, err
	}
	byType := snyk.IntegrationTypeToID(integrations)

	sourceID, sourceOK := byType[cfg.SourceIntegration]
	destID, destOK := byType[cfg.DestinationIntegration]
	if !sourceOK || !destOK {
		slog.Info("discover: skipping org — integration not configured",
			"org_id", orgID,
			"source_present", sourceOK,
			"destination_present", destOK,
		)
		return orgScanResult{orgID: orgID, orgName: orgName, skippedMissing: true}, nil
	}

	sourceTypes := strings.Split(cfg.SourceTypes(), ",")
	targets, err := client.ListTargets(ctx, orgID, sourceTypes...)
	if err != nil {
		return orgScanResult{}, err
	}

	sourceByKey := make(map[string]indexedTarget)
	destByKey := make(map[string]indexedTarget)
	out := orgScanResult{orgID: orgID, orgName: orgName}

	for _, t := range targets {
		integrationID := snyk.TargetIntegrationID(t)
		if integrationID != sourceID && integrationID != destID {
			continue
		}
		out.targetsScanned++

		repoKey, ok := match.RepoKeyFromSCMURL(t.Attributes.URL)
		if !ok {
			out.skippedNoMatchKey++
			continue
		}

		entry := indexedTarget{target: t, repoKey: repoKey}
		switch integrationID {
		case sourceID:
			sourceByKey[repoKey] = entry
		case destID:
			destByKey[repoKey] = entry
		}
	}

	for key, src := range sourceByKey {
		dest, ok := destByKey[key]
		if !ok {
			continue
		}

		out.matches = append(out.matches, buildMatch(
			orgID, orgName, key,
			src, dest,
			cfg.SourceIntegration, sourceID,
			cfg.DestinationIntegration, destID,
		))
	}

	return out, nil
}

func buildMatch(
	orgID, orgName, repoKey string,
	removeSide, keepSide indexedTarget,
	removeIntegrationType, removeIntegrationID string,
	keepIntegrationType, keepIntegrationID string,
) manifest.Target {
	displayURL := firstNonEmpty(keepSide.target.Attributes.URL, removeSide.target.Attributes.URL)

	return manifest.Target{
		SnykOrgID:             orgID,
		SnykOrgName:           orgName,
		RepoKey:               repoKey,
		RemoveTargetID:        removeSide.target.ID,
		RemoveIntegrationID:   removeIntegrationID,
		RemoveIntegrationType: removeIntegrationType,
		RemoveDisplayName:     strings.TrimSpace(removeSide.target.Attributes.DisplayName),
		RemoveURL:             strings.TrimSpace(removeSide.target.Attributes.URL),
		KeepTargetID:          keepSide.target.ID,
		KeepIntegrationID:     keepIntegrationID,
		KeepIntegrationType:   keepIntegrationType,
		KeepDisplayName:       strings.TrimSpace(keepSide.target.Attributes.DisplayName),
		KeepURL:               strings.TrimSpace(keepSide.target.Attributes.URL),
		URL:                   displayURL,
		DisplayName:           repoKey,
		Status:                manifest.StatusPending,
	}
}

func enrichTargetProjects(ctx context.Context, opts Options, target *manifest.Target) error {
	removeProjects, err := listProjectEntries(ctx, opts, target.SnykOrgID, target.RemoveTargetID)
	if err != nil {
		return err
	}
	keepProjects, err := listProjectEntries(ctx, opts, target.SnykOrgID, target.KeepTargetID)
	if err != nil {
		return err
	}
	target.RemoveProjects = removeProjects
	target.KeepProjects = keepProjects
	if opts.Config.SkipIssues {
		return nil
	}
	comparisons, err := buildProjectComparisons(ctx, opts, target.SnykOrgID, target.RepoKey, removeProjects, keepProjects)
	if err != nil {
		return err
	}
	target.ProjectComparisons = comparisons
	return nil
}

func buildProjectComparisons(
	ctx context.Context,
	opts Options,
	orgID, repoKey string,
	removeProjects, keepProjects []manifest.ProjectEntry,
) ([]manifest.ProjectComparison, error) {
	keepByKey := make(map[string]manifest.ProjectEntry, len(keepProjects))
	for _, p := range keepProjects {
		key := match.ProjectMatchKey(p.Name, repoKey)
		if key == "" {
			continue
		}
		keepByKey[key] = p
	}

	comparisons := make([]manifest.ProjectComparison, 0)
	for _, rem := range removeProjects {
		key := match.ProjectMatchKey(rem.Name, repoKey)
		keep, ok := keepByKey[key]
		if !ok {
			continue
		}

		removeIssues, err := opts.Snyk.ListOpenIssuesByProject(ctx, orgID, rem.ID, rem.Product)
		if err != nil {
			return nil, fmt.Errorf("remove project %s: %w", rem.ID, err)
		}
		keepIssues, err := opts.Snyk.ListOpenIssuesByProject(ctx, orgID, keep.ID, keep.Product)
		if err != nil {
			return nil, fmt.Errorf("keep project %s: %w", keep.ID, err)
		}

		pairs := pairIssuesByMatchKey(removeIssues, keepIssues)
		matchedIssues := make([]manifest.IssueComparison, 0, len(pairs))
		for _, pair := range pairs {
			matchedIssues = append(matchedIssues, manifest.IssueComparison{
				Key:         pair.key,
				RemoveIssue: issueDetailFromRecord(pair.removeIssue),
				KeepIssue:   issueDetailFromRecord(pair.keepIssue),
			})
		}

		slog.Info("discover: compared project issues",
			"project_match_key", key,
			"product", rem.Product,
			"remove_project", rem.ID,
			"keep_project", keep.ID,
			"matched_issues", len(matchedIssues),
			"paired_both_sides", countPairedBothSides(matchedIssues),
		)

		comparisons = append(comparisons, manifest.ProjectComparison{
			ProjectMatchKey:   key,
			Product:           rem.Product,
			RemoveProjectID:   rem.ID,
			RemoveProjectName: rem.Name,
			KeepProjectID:     keep.ID,
			KeepProjectName:   keep.Name,
			MatchedIssues:     matchedIssues,
		})
	}
	return comparisons, nil
}

func issueDetailFromRecord(record *snyk.IssueRecord) *manifest.IssueDetail {
	if record == nil {
		return nil
	}
	return &manifest.IssueDetail{
		ID:               record.ID,
		Key:              record.Key,
		Fingerprint:      record.Fingerprint,
		CreatedAt:        record.CreatedAt,
		LastIntroducedAt: record.LastIntroducedAt,
		OrgID:            record.OrgID,
		ProjectID:        record.ProjectID,
	}
}

func countPairedBothSides(comparisons []manifest.IssueComparison) int {
	n := 0
	for _, c := range comparisons {
		if c.RemoveIssue != nil && c.KeepIssue != nil {
			n++
		}
	}
	return n
}

func pairIssuesByMatchKey(removeIssues, keepIssues []snyk.IssueRecord) []issuePair {
	removeByKey := indexIssuesByMatchKey(removeIssues)
	keepByKey := indexIssuesByMatchKey(keepIssues)

	keys := make(map[string]struct{}, len(removeByKey)+len(keepByKey))
	for key := range removeByKey {
		keys[key] = struct{}{}
	}
	for key := range keepByKey {
		keys[key] = struct{}{}
	}

	sorted := make([]string, 0, len(keys))
	for key := range keys {
		sorted = append(sorted, key)
	}
	sort.Strings(sorted)

	pairs := make([]issuePair, 0, len(sorted))
	for _, key := range sorted {
		var rem *snyk.IssueRecord
		if issue, ok := removeByKey[key]; ok {
			issueCopy := issue
			rem = &issueCopy
		}
		var keep *snyk.IssueRecord
		if issue, ok := keepByKey[key]; ok {
			issueCopy := issue
			keep = &issueCopy
		}
		pairs = append(pairs, issuePair{
			key:         key,
			removeIssue: rem,
			keepIssue:   keep,
		})
	}
	return pairs
}

type issuePair struct {
	key         string
	removeIssue *snyk.IssueRecord
	keepIssue   *snyk.IssueRecord
}

func indexIssuesByMatchKey(issues []snyk.IssueRecord) map[string]snyk.IssueRecord {
	out := make(map[string]snyk.IssueRecord, len(issues))
	for _, issue := range issues {
		key := issue.MatchKey()
		if key == "" {
			continue
		}
		out[key] = issue
	}
	return out
}

func listProjectEntries(ctx context.Context, opts Options, orgID, targetID string) ([]manifest.ProjectEntry, error) {
	projects, err := opts.Snyk.ListProjectsByTarget(ctx, orgID, targetID)
	if err != nil {
		return nil, err
	}

	entries := make([]manifest.ProjectEntry, 0, len(projects))
	for _, p := range projects {
		entries = append(entries, manifest.ProjectEntry{
			ID:      p.ID,
			Name:    strings.TrimSpace(p.Attributes.Name),
			Type:    firstNonEmpty(p.Attributes.Type, p.Type),
			Product: p.ProductCategory(),
		})
	}
	return entries, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" {
			return v
		}
	}
	return ""
}

func writeSummary(w io.Writer, m *manifest.Manifest, outputPath string) {
	if m.SourceIntegration != "" {
		_, _ = fmt.Fprintf(w,
			"discover: scope=%s source=%s destination=%s orgs_scanned=%d orgs_skipped=%d targets_scanned=%d skipped_no_match_key=%d duplicate_matches=%d\n",
			m.Scope,
			m.SourceIntegration,
			m.DestinationIntegration,
			m.Summary.OrgsScanned,
			m.Summary.OrgsSkippedMissingIntegration,
			m.Summary.TargetsScanned,
			m.Summary.TargetsSkippedNoMatchKey,
			m.Summary.DuplicateMatches,
		)
	} else {
		_, _ = fmt.Fprintf(w,
			"discover: scope=%s integration=%s orgs_scanned=%d orgs_skipped=%d targets_scanned=%d skipped_no_match_key=%d duplicate_matches=%d\n",
			m.Scope,
			m.Integration,
			m.Summary.OrgsScanned,
			m.Summary.OrgsSkippedMissingIntegration,
			m.Summary.TargetsScanned,
			m.Summary.TargetsSkippedNoMatchKey,
			m.Summary.DuplicateMatches,
		)
	}
	_, _ = fmt.Fprintf(w, "discover: wrote %s\n", outputPath)
}
