# snyk-match-projects

CLI to find duplicate Snyk targets and produce a reviewable report with matched open **SCA** and **SAST** issues for migration comparison, then delete or deactivate duplicates.

## Prerequisites

- Go 1.26+
- Snyk credentials: `SNYK_TOKEN` (or OAuth env vars for Gov)

## Install

```bash
make build    # bin/snyk-match-projects
```

## Usage

Two-phase workflow: **discover** → review report → **apply**.

### SCM mode (GitHub Enterprise → Cloud migration)

Match repos by `attributes.url` across two SCM integrations in **one API call** using `source_types`:

```bash
export SNYK_TOKEN=...

# Group level: all orgs in the group
snyk-match-projects discover \
  --scope group \
  --snyk-group-id "$SNYK_GROUP_ID" \
  --source-integration github-enterprise \
  --destination-integration github-cloud-app \
  --output report.json

# Org level: specific org(s)
snyk-match-projects discover \
  --scope org \
  --org-id "$SNYK_ORG_ID" \
  --source-integration github-enterprise \
  --destination-integration github-cloud-app \
  --output report.json
```

Source targets are marked for removal; destination targets are kept.

### CLI mode

Find duplicate CLI imports for the same repo by `attributes.display_name`:

```bash
snyk-match-projects discover \
  --scope group \
  --snyk-group-id "$SNYK_GROUP_ID" \
  --integration cli \
  --output report.json
```

When multiple CLI targets share a repo key, the oldest (`created_at`) is kept.

### Apply after review

```bash
snyk-match-projects apply --input report.json --action deactivate --confirm
snyk-match-projects apply --input report.json --action delete --confirm
```

Use `--skip-issues` on discover to skip issue API calls for a faster run.

## Issue comparison

Paired projects are matched by manifest suffix (e.g. `(main):requirements.txt`) in `project_match_key`. Open issues are fetched from the [REST Issues API](https://docs.snyk.io/developer-tools/snyk-api/reference/issues) with `type=package_vulnerability` (SCA) or `type=code` (SAST), `status=open`, and `scan_item.id`/`scan_item.type=project`.

- **SCA** issues are paired by `attributes.key` from the Issues API.
- **SAST** issues are enriched via `GET /orgs/{org_id}/issues/detail/code/{attributes.key}` and paired by `fingerprint` (not `attributes.key`, which is project-scoped).

Each matched issue includes `created_at`, `last_introduced_at`, `org_id`, and `project_id` on both sides for migration comparison. Default API versions: Issues `2024-05-08` (`--snyk-issues-api-version`), Code detail `2024-10-14~experimental` (`--snyk-code-issue-detail-api-version`).

## Matching rules

| Mode | Flags | Match key |
|------|-------|-----------|
| SCM | `--source-integration` + `--destination-integration` | `attributes.url` → `org/repo` |
| CLI | `--integration cli` | `attributes.display_name` → `org/repo` |

SCM and CLI modes are mutually exclusive. CLI is never matched against SCM integrations.

## Scope

| `--scope` | Required flags | Behavior |
|-----------|----------------|----------|
| `group` | `--snyk-group-id` | Scan all orgs in the Snyk group |
| `org` | `--org-id` (repeatable) | Scan only the specified org(s) |

## Integration type keys

| Key | Example |
|-----|---------|
| `cli` | CLI imports |
| `github` | GitHub |
| `github-cloud-app` | GitHub App |
| `github-enterprise` | GitHub Enterprise |

## Development

```bash
make test
make lint
```

## Safety

- **Discover** never deletes resources.
- **Apply** without `--confirm` is dry-run only.
- Target deletion is irreversible; Snyk cascades associated projects.
