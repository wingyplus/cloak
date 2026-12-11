#!/usr/bin/env bash
#
# Checks that this checkout and upstream Cloak can read each other's data.
#
# Downloads upstream, has both versions write encoded tags and ciphertexts
# to files with compat/compat.exs, then has each version read the files the
# other one wrote.
#
# Usage: mise run compat, or compat/run.sh [WORK_DIR]
#
# Environment:
#   UPSTREAM_REPO  git URL to download (default: danielberkompas/cloak on GitHub)
#   UPSTREAM_REF   branch or tag to download (default: master)
#   MIX            command used to run mix (default: mix), e.g. "mise exec -- mix"
#   COMPAT_LARGE   set to 1 to also encrypt a 256 MiB payload (needs ~10 GB RAM
#                  with versions that copy the ciphertext into a list)
#
# The data is kept in WORK_DIR (default: a new temporary directory) so it can
# be inspected or read again later.

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SCRIPT="$ROOT/compat/compat.exs"
REPO=${UPSTREAM_REPO:-https://github.com/danielberkompas/cloak.git}
REF=${UPSTREAM_REF:-master}
MIX=${MIX:-mix}
WORK=${1:-$(mktemp -d "${TMPDIR:-/tmp}/cloak-compat.XXXXXX")}
UPSTREAM="$WORK/upstream"
DATA="$WORK/data"

step() { printf '\n==> %s\n' "$*"; }
run_mix() { (cd "$1" && shift && $MIX "$@"); }

step "Downloading $REPO ($REF) to $UPSTREAM"
rm -rf "$UPSTREAM" "$DATA"
git clone --quiet --depth 1 --branch "$REF" "$REPO" "$UPSTREAM"
# Run upstream on the same Elixir/Erlang as this checkout, so only the
# Cloak code differs.
awk '/^\[/ { tools = ($0 == "[tools]") }
     tools && /=/ { gsub(/[" ]/, ""); split($0, kv, "="); print kv[1], kv[2] }' \
  "$ROOT/mise.toml" >"$UPSTREAM/.tool-versions"
git -C "$UPSTREAM" update-index --assume-unchanged .tool-versions

compile() {
  local log="$WORK/compile-$2.log"
  if ! (run_mix "$1" deps.get && run_mix "$1" compile) >"$log" 2>&1; then
    cat "$log"
    exit 1
  fi
}

step "Compiling (logs in $WORK/compile-*.log)"
compile "$UPSTREAM" upstream
compile "$ROOT" fork

step "Upstream writes"
run_mix "$UPSTREAM" run --no-compile "$SCRIPT" write "$DATA/upstream"

step "This checkout writes"
run_mix "$ROOT" run --no-compile "$SCRIPT" write "$DATA/fork"

status=0

step "This checkout reads upstream's files"
run_mix "$ROOT" run --no-compile "$SCRIPT" read "$DATA/upstream" || status=1

step "Upstream reads this checkout's files"
run_mix "$UPSTREAM" run --no-compile "$SCRIPT" read "$DATA/fork" || status=1

step "Data kept in $DATA"
if [ $status -eq 0 ]; then echo "Both directions are compatible."; else echo "Incompatible, see above."; fi
exit $status
