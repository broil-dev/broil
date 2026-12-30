#!/bin/bash
# Copyright 2026 Broil contributors
# SPDX-License-Identifier: Apache-2.0
# deploy/check.sh: checks the active environment's deployment from the VM: HTTPS through K3s's Traefik with the
# environment's test CA, the worker's UDP host port, the environment's own namespace, the migration pod gone, and
# the NetworkPolicy that admits only database clients to PostgreSQL. The test_int suite checks the application.
set -euo pipefail
cd "$BROIL_ROOT"
export KUBECONFIG="$BROIL_ROOT/local/k3s/local.yaml"
# On a member, K3s reads its root-only configuration before any subcommand: a path that does not exist makes it read none
kubectl() { K3S_CONFIG_FILE=/nonexistent/k3s-config.yaml /usr/local/libexec/broil-k3s kubectl "$@"; }
ns=$REFERENCE_NAMESPACE
node_ip=$(scripts/node-ip.sh)
ca="local/tls/$REFERENCE_ENV/ca.crt"
fail() { echo "check: $*" >&2; exit 1; }

page=$(curl -fsS --cacert "$ca" --resolve "app.$REFERENCE_DOMAIN:443:$node_ip" "https://app.$REFERENCE_DOMAIN/")
grep -q "Hello from the $REFERENCE_ENV environment" <<<"$page" || fail "app.$REFERENCE_DOMAIN serves another page"
curl -fsS --cacert "$ca" --resolve "api.$REFERENCE_DOMAIN:443:$node_ip" "https://api.$REFERENCE_DOMAIN/healthz" >/dev/null
echo "check: https://app.$REFERENCE_DOMAIN and https://api.$REFERENCE_DOMAIN verify against the $REFERENCE_ENV test CA"

message="udp-$REFERENCE_ENV-$$"
reply=
for _ in 1 2 3 4 5; do
  reply=$(printf '%s' "$message" | nc -u -w 2 "$node_ip" "$REFERENCE_UDP_PORT" || true)
  if [[ $reply == "$message" ]]; then break; fi
done
[[ $reply == "$message" ]] || fail "UDP port $REFERENCE_UDP_PORT on $node_ip did not echo"
echo "check: UDP host port $REFERENCE_UDP_PORT echoes"

kubectl get statefulset/postgres statefulset/redis deployment/api deployment/web deployment/worker -n "$ns" >/dev/null
echo "check: the $REFERENCE_ENV workloads are in namespace $ns"
left=$(kubectl get pods -n "$ns" -l app=reference-migrate -o name)
[[ -z $left ]] || fail "a migration pod is left in $ns: $left"
echo "check: no migration pod is left"

# A pod probes PostgreSQL's port: with the client label the policy admits it, without it the policy drops it.
# K3s's policy controller admits a new pod's address shortly after the pod starts, so the probe tries once a
# second for 30 s and reports the first success. A failed connection is what the probe measures, so its error is
# kept and printed with "blocked", never thrown.
probe() {
  local pod="reference-probe-$1-$$"
  kubectl run "$pod" -n "$ns" --image=registry.reference.test/services/api:latest --image-pull-policy=Never \
    --restart=Never --labels="app=reference-probe,$2" --command -- bun -e '
      const deadline = Date.now() + 30000;
      let last = "no attempt ended";
      const attempt = () => {
        if (Date.now() > deadline) { console.log(`blocked (${last})`); process.exit(0); }
        setTimeout(attempt, 1000);
        Bun.connect({ hostname: "postgres", port: 5432, socket: {
          open() { console.log("reachable"); process.exit(0); }, data() {},
          connectError(_, error) { last = String(error); } } }).catch((error) => { last = String(error); });
      };
      attempt();' >/dev/null
  kubectl wait "pod/$pod" -n "$ns" --for=jsonpath='{.status.phase}'=Succeeded --timeout=120s >/dev/null
  kubectl logs "$pod" -n "$ns"
  kubectl delete pod "$pod" -n "$ns" --wait=false >/dev/null
}
seen=$(probe client reference.test/db-client=true)
[[ $seen == reachable ]] || fail "a database client cannot reach PostgreSQL: the probe printed '$seen'"
seen=$(probe outsider reference.test/db-client=false)
[[ $seen == blocked* ]] || fail "a pod without the client label reaches PostgreSQL: the probe printed '$seen'"
echo "check: the NetworkPolicy admits only database clients to PostgreSQL"
