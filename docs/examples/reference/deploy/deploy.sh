#!/bin/bash
# Copyright 2026 Broil contributors
# SPDX-License-Identifier: Apache-2.0
# deploy/deploy.sh: deploys the active environment into its own namespace on the shared cluster. broil run gives
# it the environment's env_vars and REFERENCE_DB_PASSWORD from the secret store.
set -euo pipefail
cd "$BROIL_ROOT"
export KUBECONFIG="$BROIL_ROOT/local/k3s/local.yaml"
# On a member, K3s reads its root-only configuration before any subcommand: a path that does not exist makes it read none
kubectl() { K3S_CONFIG_FILE=/nonexistent/k3s-config.yaml /usr/local/libexec/broil-k3s kubectl "$@"; }
ns=$REFERENCE_NAMESPACE

deploy/test-ca.sh
kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f -
kubectl create secret tls reference-tls -n "$ns" \
  --cert="local/tls/$REFERENCE_ENV/tls.crt" --key="local/tls/$REFERENCE_ENV/tls.key" \
  --dry-run=client -o yaml | kubectl apply -f -
# The password reaches kubectl on stdin, never on its command line.
printf '%s' "$REFERENCE_DB_PASSWORD" | kubectl create secret generic reference-db -n "$ns" \
  --from-file=password=/dev/stdin --dry-run=client -o yaml | kubectl apply -f -

# Stateful workloads first, ready before the migration.
deploy/render.sh data.yaml | kubectl apply -f -
kubectl rollout status statefulset/postgres -n "$ns" --timeout=300s
kubectl rollout status statefulset/redis -n "$ns" --timeout=300s

deploy/migrate.sh

# The apps after the migration. Their images are the local latest builds, so a rebuild changes no manifest and
# the restart picks it up.
deploy/render.sh apps.yaml | kubectl apply -f -
kubectl rollout restart deployment/api deployment/web deployment/worker -n "$ns"
for app in api web worker; do
  kubectl rollout status "deployment/$app" -n "$ns" --timeout=300s
done
