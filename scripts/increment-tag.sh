#!/bin/bash

imageUrl=$1
image=$2
tag=$3

# Query existing tags
tags=$(gcloud container images list-tags ${imageUrl}/${image} --format='value(tags)' | sed 's/,latest//')

# Find latest tag matching pattern
latest_tag=$(echo "$tags" | grep -oE "${tag}\.[0-9]+$" | sort -V | tail -n 1)

# Check if latest_tag exists
if [ -z "$latest_tag" ]; then
    # If the latest tag doesn't exist, set the new tag to the initial version (e.g., 336.0)
    new_tag="${tag}.0"
else
    # If the latest tag exists, parse the minor-version and increment it
    IFS='.' read -r major minor <<< "$latest_tag"
    next_minor=$((minor + 1))
    new_tag="${tag}.${next_minor}"
fi


# Return new tag
echo ${new_tag}
