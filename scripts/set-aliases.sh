#!/usr/bin/env bash
# Point opnsense-fast / opnsense-deep at any model Lemonade can serve
# (local or cloud) and verify the result. Idempotent: alias add overwrites.
set -euo pipefail

FAST=""
DEEP=""
PULL=0
LEMONADE_KEY=""
BASE_URL="http://localhost:13305/api/v1"

usage() {
    cat <<'EOF'
Usage: set-aliases.sh --fast <model> --deep <model> [--pull]
                       [--api-key KEY] [--base-url URL]

Points the opnsense-fast / opnsense-deep aliases at models Lemonade serves. Pick model
names from 'lemonade list' (fast = small instruct model with reliable JSON
mode; deep = larger model; context >= 8k).

Options:
  --fast MODEL    Model for opnsense-fast (required).
  --deep MODEL    Model for opnsense-deep (required).
  --pull          Run 'lemonade pull' first for models not yet downloaded.
  --api-key KEY   Lemonade service API key, if set.
  --base-url URL  Lemonade API root (default http://localhost:13305/api/v1).
  --help          Show this help.
EOF
}

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --fast) [[ $# -ge 2 ]] || die "--fast needs a value"; FAST="$2"; shift 2 ;;
        --deep) [[ $# -ge 2 ]] || die "--deep needs a value"; DEEP="$2"; shift 2 ;;
        --pull) PULL=1; shift ;;
        --api-key) [[ $# -ge 2 ]] || die "--api-key needs a value"; LEMONADE_KEY="$2"; shift 2 ;;
        --base-url) [[ $# -ge 2 ]] || die "--base-url needs a value"; BASE_URL="${2%/}"; shift 2 ;;
        --help|-h) usage; exit 0 ;;
        *) die "unknown option: $1 (see --help)" ;;
    esac
done

[[ -n "$FAST" && -n "$DEEP" ]] || die "--fast and --deep are required (see --help)"
command -v lemonade >/dev/null || die "lemonade CLI not found — install Lemonade Server first (https://lemonade-server.ai/docs/)"
command -v curl >/dev/null || die "curl is required"
command -v python3 >/dev/null || die "python3 is required (JSON validation)"

lem() { if [[ -n "$LEMONADE_KEY" ]]; then lemonade --api-key "$LEMONADE_KEY" "$@"; else lemonade "$@"; fi; }
auth_args=()
[[ -n "$LEMONADE_KEY" ]] && auth_args=(-H "Authorization: Bearer $LEMONADE_KEY")

known() { lem list 2>/dev/null | grep -qw -- "$1"; }

ensure_model() {
    local model="$1"
    if known "$model"; then
        echo "[=] $model present in lemonade list"
        return 0
    fi
    if [[ $PULL -eq 1 ]]; then
        echo "[+] pulling $model ..."
        lem pull "$model" || die "lemonade pull $model failed (check the name in 'lemonade list')"
        known "$model" || die "$model still not in 'lemonade list' after pull"
        return 0
    fi
    die "$model not found in 'lemonade list' — re-run with --pull, or pick a name from the list"
}

ensure_model "$FAST"
ensure_model "$DEEP"

# ---- aliases (overwrite = idempotent) ----
lem alias add opnsense-fast "$FAST"
lem alias add opnsense-deep "$DEEP"

# ---- verify via GET <root>/internal/aliases (root = base URL minus /api/v1) ----
ROOT="$(printf '%s' "$BASE_URL" | sed -E 's#/(api/v1|v1)$##')"
ALIASES_JSON="$(curl -fsS --max-time 30 "${auth_args[@]}" "$ROOT/internal/aliases")" \
    || die "GET $ROOT/internal/aliases failed"
printf '%s' "$ALIASES_JSON" | python3 -c '
import json, sys
expected = {"opnsense-fast": sys.argv[1], "opnsense-deep": sys.argv[2]}
entries = {e.get("alias"): e for e in json.load(sys.stdin).get("aliases", [])}
for alias, target in expected.items():
    entry = entries.get(alias)
    if not entry or entry.get("target") != target:
        sys.exit(f"{alias} does not resolve to {target}: {entry}")
    print("[+] /internal/aliases: %s -> %s (recipe=%s)" % (alias, target, entry.get("recipe")))
' "$FAST" "$DEEP" || die "alias verification failed"

# ---- one tiny JSON smoke call per alias ----
smoke() {
    local alias="$1" body reply
    body="$(python3 - "$alias" <<'PY'
import json, sys
print(json.dumps({
    "model": sys.argv[1],
    "messages": [{"role": "user", "content": 'Reply with exactly this JSON object: {"ok": true}'}],
    "temperature": 0,
    "max_tokens": 256,
    "response_format": {"type": "json_object"},
}))
PY
)"
    reply="$(curl -fsS --max-time 120 "${auth_args[@]}" \
        -H 'Content-Type: application/json' \
        -d "$body" "$BASE_URL/chat/completions")" || return 1
    printf '%s' "$reply" | python3 -c '
import json, sys
json.loads(json.load(sys.stdin)["choices"][0]["message"]["content"])
' 2>/dev/null
}

for alias in opnsense-fast opnsense-deep; do
    smoke "$alias" || die "JSON smoke call failed for $alias — try a model with reliable JSON mode, or set FAST_REASONING_EFFORT=/DEEP_REASONING_EFFORT= empty"
    echo "[+] $alias: JSON smoke call OK"
done

echo "[done] aliases updated — no SecWatch restart needed"