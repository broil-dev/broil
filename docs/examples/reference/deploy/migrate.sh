#!/bin/bash
# Copyright 2026 Broil contributors
# SPDX-License-Identifier: Apache-2.0
# deploy/migrate.sh, run by deploy/deploy.sh, which exports KUBECONFIG: the migration as one pod of the API's
# image, created without attaching, its log followed to its end, and deleted once it has ended. When this script
# loses contact with the cluster before the pod ended, it fails and leaves the pod running under the database's
# migration lock, naming the pod. A later deploy uses a new pod name, and its migration waits on that lock.
set -euo pipefail
# On a member, K3s reads its root-only configuration before any subcommand: a path that does not exist makes it read none
kubectl() { K3S_CONFIG_FILE=/nonexistent/k3s-config.yaml /usr/local/libexec/broil-k3s kubectl "$@"; }
ns=$REFERENCE_NAMESPACE
pod="reference-migrate-$$-$(date +%s)"

left_running() {
  echo "migrate: lost contact with pod $pod in namespace $ns, which keeps running under its migration lock" >&2
  echo "migrate: follow it with: KUBECONFIG=$KUBECONFIG K3S_CONFIG_FILE=/nonexistent/k3s-config.yaml /usr/local/libexec/broil-k3s kubectl logs -f $pod -n $ns" >&2
  echo "migrate: once it has ended, delete it with: KUBECONFIG=$KUBECONFIG K3S_CONFIG_FILE=/nonexistent/k3s-config.yaml /usr/local/libexec/broil-k3s kubectl delete pod $pod -n $ns" >&2
  exit 1
}
# One field of the pod; five failed reads in a row are lost contact.
field() {
  local failed=0 out
  until out=$(kubectl get pod "$pod" -n "$ns" -o "jsonpath=$1"); do
    failed=$((failed + 1))
    if [ "$failed" -ge 5 ]; then left_running; fi
    sleep 2
  done
  printf '%s\n' "$out"
}

REFERENCE_MIGRATE_POD=$pod "$BROIL_ROOT/deploy/render.sh" migrate.yaml | kubectl create -f - >&2
phase=Pending
waited=0
while [ "$phase" = Pending ]; do
  if [ "$waited" -ge 300 ]; then
    kubectl delete pod "$pod" -n "$ns" --wait=false >&2
    echo "migrate: pod $pod did not start within 300 s" >&2
    exit 1
  fi
  sleep 2
  waited=$((waited + 2))
  phase=$(field '{.status.phase}')
done
kubectl logs -f "$pod" -n "$ns" || echo "migrate: the log follow of $pod broke" >&2
while [ "$phase" != Succeeded ] && [ "$phase" != Failed ]; do
  sleep 2
  phase=$(field '{.status.phase}')
done
code=$(field '{.status.containerStatuses[0].state.terminated.exitCode}')
kubectl delete pod "$pod" -n "$ns" --wait=false >&2
if [ "$code" != 0 ]; then
  echo "migrate: pod $pod ended $phase with exit code ${code:-none}" >&2
  exit 1
fi
