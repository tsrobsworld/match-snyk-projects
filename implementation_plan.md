# Implementation Plan: Match Duplicate Snyk Projects (same integration)

## Goal
Find duplicate Snyk targets within a **single integration type** at group or org scope. No cross-type matching (CLI vs SCM).

## Scope
| `--scope` | Required | Behavior |
|-----------|----------|----------|
| `group` | `--snyk-group-id` | All orgs in group |
| `org` | `--org-id` | Specific org(s) |

## Matching
- Single `--integration` (e.g. `cli`, `github-cloud-app`)
- SCM: match key from `attributes.url`
- CLI: match key from `attributes.display_name`
- Duplicates within same integration sharing repo key → keep oldest `created_at`, remove newer

## Commands
- `discover` — scan + issue counts → JSON report
- `apply` — delete/deactivate/activate duplicates from report
