#!/usr/bin/env bash
# Publish mountmap 0.1.0 to github.com/davidpluharik-wq/mountmap.
#
# Safe to run twice: each step checks whether it already happened. It never
# force-pushes and never touches any other repository.

set -euo pipefail

cd "$(dirname "$0")"

REPO="davidpluharik-wq/mountmap"
DESCRIPTION="Audit fstab and systemd mount units offline: boot hazards, duplicates, unsafe options."
TOPICS='{"names":["fstab","systemd","mount","linux","boot","audit","sysadmin","cli"]}'
TAG="v0.1.0"

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()  { printf '  ok  %s\n' "$*"; }
skip() { printf '  --  %s\n' "$*"; }

say "Checking local repository"
if [ "$(git branch --show-current)" != "main" ] || [ -n "$(git status --porcelain)" ]; then
  echo "  Publish requires main with all changes committed." >&2
  exit 1
fi
EXPECTED_REMOTE="https://github.com/$REPO.git"
if [ "$(git remote get-url --push origin)" != "$EXPECTED_REMOTE" ]; then
  echo "  Expected origin push URL: $EXPECTED_REMOTE" >&2
  exit 1
fi
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  if [ "$(git rev-parse "$TAG^{commit}")" != "$(git rev-parse HEAD)" ]; then
    echo "  $TAG points to a different commit; review the release version before publishing." >&2
    exit 1
  fi
fi

say "Checking authentication"
LOGIN=$(gh api user --jq .login)
if [ "$LOGIN" != "davidpluharik-wq" ]; then
  echo "  Logged in as $LOGIN, expected davidpluharik-wq." >&2
  echo "  Run: gh auth login -h github.com" >&2
  exit 1
fi
ok "authenticated as $LOGIN"

say "Checking the repository exists"
if gh repo view "$REPO" >/dev/null 2>&1; then
  ok "repository exists"
else
  gh repo create "$REPO" --public --description "$DESCRIPTION"
  ok "created public repository $REPO"
fi

say "Pushing main"
git push -u origin main
ok "main pushed"

say "Setting repository metadata"
gh api -X PATCH "repos/$REPO" -f description="$DESCRIPTION" >/dev/null
ok "description set"
gh api -X PUT "repos/$REPO/topics" --input - <<<"$TOPICS" >/dev/null
ok "8 topics set"

say "Tagging $TAG"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  skip "tag $TAG already exists locally"
else
  git tag -a "$TAG" -m "mountmap 0.1.0"
  ok "tagged $TAG"
fi
git push origin "$TAG"
ok "tag pushed"

say "Creating the release"
if gh release view "$TAG" -R "$REPO" >/dev/null 2>&1; then
  skip "release $TAG already exists"
else
  gh release create "$TAG" --verify-tag -R "$REPO" --title "mountmap 0.1.0" --notes-file - <<'NOTES'
First release. Offline audit of fstab and systemd mount configuration for a staged Linux root.

### What it does

- Parses `/etc/fstab` (comments, `\040`/`\011`/`\134` escapes, 4-6 fields, passno/freq
  validation) and systemd `.mount`/`.automount` units across the standard load path
  (`/etc` > `/run` > `/usr/local/lib` > `/usr/lib`) with empty//dev/null masks and
  unit-name escaping.
- Merges definitions by normalized mountpoint inside a root-confined resolver: absolute
  symlinks resolve inside the image root, `..` is clamped and symlink hops are limited.
- Commands: `audit` (default), `list`, `explain TARGET`.
- Checks: duplicate targets, network mounts without `_netdev`, missing `nofail`, missing
  mountpoints (error for local, warning for network), symlink loops, root passno,
  malformed fstab/unit lines, missing unit source/type, invalid `Where=` and dangling
  automounts.
- Stable JSON output, exit codes 0/1/2, `--fail-on findings|never`, and a synthetic demo
  root with reproducible generation (`tools/make_demo.py --check`).

### Notes

- Python 3.9+, zero runtime dependencies, 117 tests, MIT licensed.
- Drop-ins, generators, `/etc/fstab.d` and live kernel state are intentionally out of
  scope for this release (documented in the README).
NOTES
  ok "release published"
fi

say "Done"
printf '  repo     https://github.com/%s\n' "$REPO"
printf '  release  https://github.com/%s/releases/tag/%s\n' "$REPO" "$TAG"
printf '  actions  https://github.com/%s/actions\n' "$REPO"
cat <<'NEXT'

Next: wait for CI to finish on Python 3.9, 3.11, 3.13 and 3.14. Once it is green,
add this line under the first heading in README.md and commit:

  [![CI](https://github.com/davidpluharik-wq/mountmap/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/mountmap/actions/workflows/ci.yml)

Only add the badge if the run passed.
NEXT
