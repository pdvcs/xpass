#!/usr/bin/env bash
# Builds ./xpass with version info. Override with VERSION=... ./local-build.sh
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${VERSION:-v0.1.0}" exec make build
