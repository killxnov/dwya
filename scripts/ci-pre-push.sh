#!/bin/sh
# Optional hook source. Not installed automatically.
# The gate intentionally accepts only updates of the currently checked-out
# commit or its tag. Test and review other commits in their own checkout.
set -eu
root=$(git rev-parse --show-toplevel)
head=$(git rev-parse HEAD)
changed=0
while read -r local_ref local_sha remote_ref remote_sha; do
  [ -n "$local_ref" ] || continue
  case "$local_ref" in
    "(delete)") continue ;;
  esac
  actual=$(git rev-parse "$local_sha^{commit}")
  if [ "$actual" != "$head" ]; then
    printf '%s\n' "Gate: push a commit from its own clean, verified checkout." >&2
    exit 1
  fi
  changed=1
done
if [ "$changed" -eq 1 ]; then
  cd "$root"
  node scripts/ci-gate.mjs
fi
