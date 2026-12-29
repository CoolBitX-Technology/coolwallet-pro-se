#!/bin/bash
# Prints the next tag for an image: <tag>.<n>, where n is one more than the
# highest <tag>.<n> in the registry, or 0 when there is none.
#
# Usage: increment-tag.sh <image url> <image> <tag>
#
# Fails without printing a tag when the registry cannot be queried, so that a
# failed query is never taken for "no tag yet".

set -euo pipefail

if [ $# -ne 3 ] || [ -z "$1" ] || [ -z "$2" ] || [ -z "$3" ]; then
    echo "Usage: increment-tag.sh <image url> <image> <tag>" >&2
    exit 1
fi

imageUrl=$1
image=$2
tag=$3

# Query existing tags (one image per line, its tags separated by commas)
tags=$(gcloud container images list-tags "${imageUrl}/${image}" --format='value(tags)')

# Highest <n> among the tags that are exactly <tag>.<n>
latest_minor=$(echo "$tags" | tr ',;' '\n\n' | sed -n "s/^${tag}\.\([0-9][0-9]*\)\$/\1/p" | sort -n | tail -n 1)

if [ -z "$latest_minor" ]; then
    # No tag for this version yet: start at <tag>.0 (e.g. 336.0)
    new_tag="${tag}.0"
else
    new_tag="${tag}.$((latest_minor + 1))"
fi

# Return new tag
echo "${new_tag}"
