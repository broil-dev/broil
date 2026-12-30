#!/bin/bash
# Copyright 2026 Broil contributors
# SPDX-License-Identifier: Apache-2.0
# scripts/run-suite.sh <lint|unit|int> [bun test arguments]: runs one test suite in a container from the test
# image. With REFERENCE_LIVE_MOUNT=1 (dev) the working tree is mounted over the image's copy, so a rerun sees an
# edit without a rebuild.
set -euo pipefail
suite=$1
shift
args=(--rm --user "$(id -u):$(id -g)" -e HOME=/tmp --tmpfs /tmp:rw,exec,size=512m --shm-size 256m)
if [[ $REFERENCE_LIVE_MOUNT == 1 ]]; then
  for dir in shared services tests; do args+=(-v "$BROIL_ROOT/$dir:/work/$dir:ro"); done
fi
case $suite in
  lint) args+=(--network host); command=(bash tests/lint.sh) ;;
  unit) args+=(--network host); command=(bun test tests/unit "$@") ;;
  int)
    node_ip=$("$BROIL_ROOT/scripts/node-ip.sh")
    ca=/run/reference/ca.crt
    args+=(--add-host "app.$REFERENCE_DOMAIN:$node_ip" --add-host "api.$REFERENCE_DOMAIN:$node_ip"
      -v "$BROIL_ROOT/local/tls/$REFERENCE_ENV/ca.crt:$ca:ro"
      -e REFERENCE_ENV -e REFERENCE_DOMAIN -e "REFERENCE_CA=$ca" -e "NODE_EXTRA_CA_CERTS=$ca")
    command=(bun test tests/int "$@")
    ;;
  *) echo "run-suite: unknown suite $suite, expected lint, unit or int" >&2; exit 2 ;;
esac
exec broil nerdctl run "${args[@]}" registry.reference.test/tests/suite:latest "${command[@]}"
