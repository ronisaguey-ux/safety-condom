#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
npx tsgo
node test/unit.mjs
node test/daemon.mjs
echo ALL_TESTS_OK
