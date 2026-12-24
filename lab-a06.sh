#!/usr/bin/env bash
# Lab-only helper to install and activate a pinned outdated plugin version for OWASP A06.
# Usage: ./lab-a06.sh <slug> <version>

set -euo pipefail

SLUG="${1:-<slug>}"
VERSION="${2:-<version>}"

if [[ "$SLUG" == "<slug>" || "$VERSION" == "<version>" ]]; then
  echo "Usage: $0 <slug> <version>"
  echo "Example: $0 example-plugin 1.2.3"
  exit 1
fi

# Install the pinned old version and activate it (lab-only; never run on production).
wp plugin install "$SLUG" --version="$VERSION" --activate --force
wp plugin status "$SLUG"
