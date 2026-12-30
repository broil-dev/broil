#!/bin/bash
# Copyright 2026 Broil contributors
# SPDX-License-Identifier: Apache-2.0
# deploy/render.sh <manifest>: prints deploy/manifests/<manifest> with the active environment's values in place of
# its ${REFERENCE_...} placeholders.
set -euo pipefail
sed -e "s|\${REFERENCE_NAMESPACE}|$REFERENCE_NAMESPACE|g" \
  -e "s|\${REFERENCE_ENV}|$REFERENCE_ENV|g" \
  -e "s|\${REFERENCE_DOMAIN}|$REFERENCE_DOMAIN|g" \
  -e "s|\${REFERENCE_UDP_PORT}|$REFERENCE_UDP_PORT|g" \
  -e "s|\${REFERENCE_MIGRATE_POD}|${REFERENCE_MIGRATE_POD:-}|g" \
  "$BROIL_ROOT/deploy/manifests/$1"
