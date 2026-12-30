#!/bin/bash
# Copyright 2026 Broil contributors
# SPDX-License-Identifier: Apache-2.0
# tests/lint.sh: bundles every entry point, so a syntax error or an unresolved import fails the suite.
set -euo pipefail
cd /work
bun build --target=bun --outdir=/tmp/lint \
  services/api/server.ts services/api/migrate.ts services/web/server.ts services/worker/worker.ts >/dev/null
echo "lint: every entry point bundles"
