#!/usr/bin/env bash
# Validate SERAPH's Falco local rules (config/falco_rules.local.yaml) with the same Falco
# version/image the seraph-falco container runs, in a throwaway container.
# Read-only: never touches the running seraph-falco container.
#
# Usage:
#   bash scripts/validate_falco_local_rules.sh [RULES_FILE]
#   FALCO_IMAGE=falcosecurity/falco:latest bash scripts/validate_falco_local_rules.sh
#
# Also fails on priorities Falco does not accept (emergency|alert|critical|error|
# warning|notice|informational|info|debug), e.g. the invalid `priority: HIGH` that
# took seraph-falco down on 24 Dec 2026.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -f "$HERE/../config/falco_rules.local.yaml" ]; then
  DEF="$HERE/../config/falco_rules.local.yaml"   # repo layout
else
  DEF="$HERE/falco_rules.local.yaml"              # staged bundle layout
fi
RULES="${1:-$DEF}"
IMAGE="${FALCO_IMAGE:-falcosecurity/falco:latest}"

if [ ! -f "$RULES" ]; then
  echo "FAIL: rules file not found: $RULES" >&2
  exit 2
fi
RULES="$(cd "$(dirname "$RULES")" && pwd)/$(basename "$RULES")"

rc=0

# 1. Static priority check (clear error even without docker)
BAD="$(grep -nE '^[[:space:]]*priority:' "$RULES" \
  | grep -viE 'priority:[[:space:]]*(emergency|alert|critical|error|warning|notice|informational|info|debug)[[:space:]]*$' || true)"
if [ -n "$BAD" ]; then
  echo "FAIL: invalid Falco priority value(s) in $RULES:"
  echo "$BAD"
  rc=1
else
  echo "OK: all priority values are valid Falco syslog priorities"
fi

# 2. Real schema validation by Falco itself
if command -v docker >/dev/null 2>&1; then
  OUT="$(docker run --rm --network none --entrypoint /usr/bin/falco \
        -v "$RULES:/tmp/falco_rules.local.yaml:ro" \
        "$IMAGE" -V /etc/falco/falco_rules.yaml -V /tmp/falco_rules.local.yaml 2>&1)"
  VRC=$?
  echo "$OUT" | grep -E '(: Ok|: Invalid|LOAD_ERR|priority:|rules content|rule .*:)' || true
  if [ $VRC -ne 0 ] || echo "$OUT" | grep -q 'LOAD_ERR'; then
    echo "FAIL: falco -V rejected $RULES (exit $VRC)"
    rc=1
  else
    echo "OK: falco -V accepted $RULES"
  fi
else
  echo "WARN: docker not available; skipped falco -V"
fi

echo "sha256: $(sha256sum "$RULES" | awk '{print $1}')"
[ $rc -eq 0 ] && echo "VALIDATION_OK" || echo "VALIDATION_FAILED"
exit $rc
