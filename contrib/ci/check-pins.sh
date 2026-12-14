#!/usr/bin/env bash
# Fails when a Docker base image in a Dockerfile is not pinned by digest.
set -euo pipefail
cd "$(dirname "$0")/../.."
bad=0
mapfile -t dockerfiles < <(git ls-files '*Dockerfile*')
for f in "${dockerfiles[@]}"; do
    while read -r line image; do
        case "$image" in
            *@sha256:*) ;;
            *) echo "pin check: $f:$line base image '$image' has no @sha256 digest" >&2; bad=1 ;;
        esac
    done < <(awk 'tolower($1) == "from" { img = $2; if (!(img in stage)) print NR, img; if (tolower($3) == "as") stage[$4] = 1 }' "$f")
done
exit $bad
