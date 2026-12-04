#!/usr/bin/env bash
# Run keyless make targets, timing each, then compare every paper macro with the committed numbers.tex.
#   scripts/reproduce.sh target ...      (called by `make reproduce` and `make reproduce-full`)
# Targets named agentdojo-* or llmail-* need .venv-agentdojo (scripts/setup_agentdojo.sh) and are SKIPPED without it.
# Afterwards, regenerated files that differ from the committed copy only in run dates/timings are restored, so the
# tree stays clean; KEEP=1 leaves them as written.
set -uo pipefail
cd "$(dirname "$0")/.."
PY="${PY:-.venv/bin/python}"
AGENTDOJO_PY="${AGENTDOJO_PY:-.venv-agentdojo/bin/python}"
unset ARC_API_KEY GOOGLE_APPLICATION_CREDENTIALS

pre_dirty=$(git diff --name-only)
failed=0
skipped=0
summary=""
for t in "$@"; do
  case "$t" in
    agentdojo-*|llmail-*)
      if [ ! -x "$AGENTDOJO_PY" ]; then
        summary+=$(printf '\n  %-24s SKIPPED (needs AgentDojo: scripts/setup_agentdojo.sh)' "$t"); skipped=$((skipped + 1)); continue; fi ;;
    heldout-agreement)
      if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
        summary+=$(printf '\n  %-24s SKIPPED (needs Node 22+ and npm: make ts-setup)' "$t"); skipped=$((skipped + 1)); continue; fi ;;
  esac
  echo "== make $t"
  s=$(date +%s)
  if make --no-print-directory "$t"; then st=ok; else st=FAILED; failed=1; fi
  summary+=$(printf '\n  %-24s %-7s %4ss' "$t" "$st" "$(( $(date +%s) - s ))")
done
echo
echo "reproduce: targets$summary"
"$PY" scripts/check_numbers.py || failed=1
if [ "${KEEP:-0}" = 1 ]; then "$PY" scripts/restore_regenerated.py --keep $pre_dirty || failed=1
else "$PY" scripts/restore_regenerated.py $pre_dirty || failed=1; fi
if [ "$failed" != 0 ]; then echo "reproduce: FAILED"
elif [ "$skipped" != 0 ]; then echo "reproduce: PARTIAL ($skipped target(s) skipped; see summary)"
else echo "reproduce: OK (all requested targets ran)"; fi
exit $failed
