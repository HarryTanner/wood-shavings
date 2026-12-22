#!/usr/bin/env bash
# Locks down the GitHub repository and turns on Pages. Run ONCE, after the first push.
#
#   scripts/setup-github.sh YOUR-USERNAME/wood-shavings          # real run (needs: gh auth login)
#   DRY_RUN=1 scripts/setup-github.sh YOUR-USERNAME/wood-shavings # prints what it would send
#
# Every step is idempotent enough to re-run. Failures are reported at the end.
set -uo pipefail

REPO="${1:-}"
DOMAIN="harryjamestanner.com"
[[ "$REPO" =~ ^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$ ]] || { echo "usage: $0 OWNER/REPO" >&2; exit 2; }
FAILED=()

api() { # api METHOD ENDPOINT JSON  (JSON is validated before anything is sent)
  local method="$1" endpoint="$2" body="$3"
  if ! printf '%s' "$body" | python3 -c 'import json,sys; json.load(sys.stdin)'; then
    echo "BAD JSON for $method $endpoint" >&2; FAILED+=("$method $endpoint (bad json)"); return 1
  fi
  if [[ "${DRY_RUN:-}" == "1" ]]; then
    echo "--- $method /repos/$REPO$endpoint"; echo "$body"; return 0
  fi
  if ! printf '%s' "$body" | gh api -X "$method" "repos/$REPO$endpoint" --input - >/dev/null; then
    echo "FAILED: $method $endpoint" >&2; FAILED+=("$method $endpoint"); return 1
  fi
  echo "ok: $method $endpoint"
}

# 1. Repo features: no issues/wiki/projects/discussions (nothing for strangers to write to).
api PATCH "" '{"has_issues":false,"has_wiki":false,"has_projects":false,"has_discussions":false,
  "delete_branch_on_merge":true,"allow_squash_merge":true,"allow_merge_commit":false,"allow_rebase_merge":false,
  "security_and_analysis":{"secret_scanning":{"status":"enabled"},"secret_scanning_push_protection":{"status":"enabled"}}}'

# 2. Ruleset on main: no deletion, no force-push, signed commits only (GitHub-web commits are signed).
api POST /rulesets '{"name":"protect-main","target":"branch","enforcement":"active","bypass_actors":[],
  "conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},
  "rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"}]}'

# 3. Actions: GitHub-owned actions only, read-only token by default, approval for any outside contributor.
api PUT /actions/permissions '{"enabled":true,"allowed_actions":"selected"}'
api PUT /actions/permissions/selected-actions '{"github_owned_allowed":true,"verified_allowed":false,"patterns_allowed":[]}'
api PUT /actions/permissions/workflow '{"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}'
api PUT /actions/permissions/fork-pr-contributor-approval '{"approval_policy":"all_external_contributors"}'

# 4. Pages: built by the workflow, custom domain, HTTPS enforced.
api POST /pages '{"build_type":"workflow"}'   # "already exists" on re-runs is fine
api PUT  /pages "{\"cname\":\"$DOMAIN\",\"build_type\":\"workflow\",\"https_enforced\":true}"

# 5. Only the main branch may deploy to the github-pages environment.
api PUT  /environments/github-pages '{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}'
api POST /environments/github-pages/deployment-branch-policies '{"name":"main","type":"branch"}'

echo
if ((${#FAILED[@]})); then
  echo "Some steps failed (some are expected on a first run, see MORNING.md):"
  printf '  - %s\n' "${FAILED[@]}"
  exit 1
fi
echo "All steps completed."
