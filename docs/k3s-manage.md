# Inspect and manage an owned K3s target

Use this guide once a target is [created](k3s-create.md): to check and export
administrator access, to deploy the project with its own scripts, to use K3s's
packaged add-ons, and to reset the cluster to empty. Broil keeps declarations,
recorded operations and current observations distinct: an earlier successful
operation is not a current health check.

Start with a created target, its unchanged declaration, the matching Broil and
profile, and trusted SSH routes. Run Bash commands on the Linux controller from
the configured project root. The examples use the
[shared declaration](k3s.md#share-a-machine-and-a-target-between-environments):
environments `dev` and `ci` on one development VM, machine `vm` and target
`local`. Each command names its environment with `broil env <environment>`,
or runs in a `broil env dev` shell.

## Check administrator access

`access check` verifies the existing managed administrator access live and
writes nothing:

```sh
broil env dev broil k3s access check local --format json
```

It exits 0 only after verifying the access through the acting first server's
managed kubeconfig, with the cluster's CA and identity. Inspect the report's
`access`, `observations` and `failure` fields. Broil never uses an ambient
kubeconfig and never refreshes missing or expired access. A target with no
cluster yet reports recovery `create`; unsafe or expired existing access is
refused as reported, never treated as absence. The
[access reference](k3s-operations.md#check-and-export-administrator-access)
describes the report.

## Export administrator access deliberately

Export grants the existing administrator credential's privileges and expiry.
It is not a reduced role, renewal or revocable Broil session. You own the file,
its backups and every copy; deleting one file revokes none of them.

On the Linux controller, choose a new file below an existing private directory
owned by your user with mode 0700. All ancestors must be trusted, without
symlinks or untrusted write access. For a deploy script, keep it in a
directory of its own inside the project, out of version control:

```sh
install -d -m 0700 local/k3s
broil env dev broil k3s access export local --output local/k3s/local.yaml --format json
```

Success reports `export.publication: published` after live verification and
atomic, durable publication of a complete 0600 file. Broil changes no default
context or environment and overwrites no existing entry. Repeating against that
file refuses. Expired or unsafe managed access is refused without raw fallback.
An interrupted export may leave protected temporary or final residue; inspect
`export.temporary_residue`, publication and recovery before doing anything else.
Cancellation is not proof of absence or secure erasure.

`access export` refuses a destination that the ambient `KUBECONFIG` names.
Scripts that use the exported file name it themselves, so do not set
`KUBECONFIG` in `env_vars`. On a shared target export runs from either
environment, and one file serves every environment that shares the cluster.
After a [recreate](k3s-create.md#recreate-the-target) the old file no longer
works: delete it and export again.

## Deploy with your own scripts

A project deploys with its own `kubectl` scripts and runs them through
`broil run` against the cluster that Broil created, with the kubeconfig that
`access export` wrote. Objects that such scripts apply are outside Broil's records:
Broil neither tracks them nor checks their health. The
[reference example](examples/reference/README.md) puts every recipe below
together in one project.

The script is declared once in `dev`, which `ci` inherits, and each
environment has its own `SHOP_NAMESPACE` and `SHOP_APP_HOST` in `env_vars`:

```yaml
environments:
  dev:
    scripts:
      deploy: deploy/deploy.sh
```

Prepare the kubeconfig once per cluster, as above, then deploy each
environment, either one command at a time:

```sh
broil env dev broil run deploy
broil env ci broil run deploy
```

or from an environment shell, where every command runs in that environment
until `exit`:

```console
$ broil env dev
[shop dev] $ broil run deploy
[shop dev] $ exit
```

`broil run` gives the script the active environment's env vars with
`BROIL_ROOT` and `BROIL_ENV`, so one script deploys `dev` into `shop-dev` and
`ci` into `shop-ci` on the same cluster. One exported file serves both
environments, because they share one cluster.

The script calls the kubectl inside the pinned K3s executable that
[`k3s provision`](k3s-create.md#install-the-host-prerequisites) installed,
`/usr/local/libexec/broil-k3s kubectl`, at the cluster's own version. It
exists only on members, so a script that uses it runs on a machine that is
also a member, such as a development VM that is its own controller. On a
member the executable reads K3s's own configuration under `/etc/rancher/k3s`,
which only root can read, before it runs any subcommand. The script sets
`K3S_CONFIG_FILE` to a path that does not exist, so that it reads none and
talks to the cluster through `KUBECONFIG` alone.

```sh
#!/bin/bash
# deploy/deploy.sh: SHOP_ENV, SHOP_NAMESPACE and SHOP_APP_HOST come from the environment's env_vars
set -euo pipefail
export KUBECONFIG="$BROIL_ROOT/local/k3s/local.yaml"
# On a member, K3s reads its root-only configuration before any subcommand: a path that does not exist makes it read none
kubectl() { K3S_CONFIG_FILE=/nonexistent/k3s-config.yaml /usr/local/libexec/broil-k3s kubectl "$@"; }

kubectl create namespace "$SHOP_NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -
kubectl create secret tls shop-tls -n "$SHOP_NAMESPACE" \
  --cert=deploy/test-tls/tls.crt --key=deploy/test-tls/tls.key --dry-run=client -o yaml | kubectl apply -f -
deploy/render.sh db.yaml | kubectl apply -f -
kubectl rollout status deployment/db -n "$SHOP_NAMESPACE" --timeout=300s
deploy/migrate.sh                       # a one-off pod, watched and deleted on success
deploy/render.sh api.yaml | kubectl apply -f -
kubectl rollout restart deployment/api -n "$SHOP_NAMESPACE"
kubectl rollout status deployment/api -n "$SHOP_NAMESPACE" --timeout=300s
```

`deploy/render.sh` stands for the project's own renderer, which writes the
environment's values into its manifests. The recipes below show each step.
Images that [`broil image build`](images.md) wrote
into K3s's containerd need no registry on a one-member target; a rebuilt
`latest` leaves the Deployment unchanged, which is why the script keeps its
`kubectl rollout restart`.

### Apply in order and wait for readiness

The script owns the order. Apply stateful workloads first and wait until they
are ready before anything that needs them runs:

```sh
deploy/render.sh db.yaml | kubectl apply -f -
deploy/render.sh redis.yaml | kubectl apply -f -
kubectl rollout status deployment/db -n "$SHOP_NAMESPACE" --timeout=300s
kubectl rollout status statefulset/redis -n "$SHOP_NAMESPACE" --timeout=300s
kubectl wait pod -l app=db -n "$SHOP_NAMESPACE" --for=condition=Ready --timeout=300s
```

`kubectl rollout status` waits for a Deployment, StatefulSet or DaemonSet to
finish its rollout; `kubectl wait` waits for a condition of the selected
objects. Each exits non-zero at its timeout, which `set -e` turns into a failed
deploy.

### Run a one-off migration pod

Run migrations as one pod of an image pinned by digest, after the database is
ready and before the application rolls out. The pod is created without
attaching, its log is followed to its end, and it is deleted once it has
ended. When the script loses contact with the cluster before the pod ended, it
fails and leaves the pod running under the application's own migration lock,
naming the pod and the commands that follow and delete it. A later deploy uses
a new pod name, and its migration waits on that lock, which the application's
migration tool takes in the database:

```sh
#!/bin/bash
# deploy/migrate.sh, run by deploy/deploy.sh, which exports KUBECONFIG
# SHOP_MIGRATE_IMAGE is repository@sha256:<digest>, never a moving tag
set -euo pipefail
# On a member, K3s reads its root-only configuration before any subcommand: a path that does not exist makes it read none
kubectl() { K3S_CONFIG_FILE=/nonexistent/k3s-config.yaml /usr/local/libexec/broil-k3s kubectl "$@"; }
ns=$SHOP_NAMESPACE
pod="shop-migrate-$$-$(date +%s)"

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

kubectl run "$pod" -n "$ns" --restart=Never --image="$SHOP_MIGRATE_IMAGE" \
  --image-pull-policy=IfNotPresent --labels=app=shop-migrate \
  --command -- /app/bin/migrate up >&2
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
```

`field` runs in a command substitution, so its `exit` ends only that
subshell; the assignment that called it then fails, and `set -e` stops the
script with the pod left running and named. The pod gets its database
credentials from a Secret that the script applied earlier, through the
manifest's `secretKeyRef`s or `kubectl run --overrides`, never on the command
line.

### Serve a TLS certificate from files

Create the Ingress's TLS Secret from certificate and key files, for example a
test CA's certificate for development hosts. Rendering it client-side and
applying it makes the step repeatable:

```sh
kubectl create secret tls shop-tls -n "$SHOP_NAMESPACE" \
  --cert=deploy/test-tls/tls.crt --key=deploy/test-tls/tls.key \
  --dry-run=client -o yaml | kubectl apply -f -
```

Files in the checkout suit fixed test values such as a test CA's key; keep
production keys in the [secret store](secrets.md). Broil issues no
certificates and renews none.

### Label nodes

A script labels nodes for its node selectors with `--overwrite`, so a repeat
changes nothing:

```sh
for node in $(kubectl get nodes -o jsonpath='{.items[*].metadata.name}'); do
  kubectl label node "$node" shop-data=true --overwrite >/dev/null
done
```

Labels can instead be declared in the member's `labels`, which K3s sets when
the node first starts. They are fixed at creation: a changed label is a
changed declaration, which only a [recreate](k3s-create.md#recreate-the-target)
adopts. Keys with the reserved prefix `broil.dev/` are refused.

### Restart after a ConfigMap change

A changed ConfigMap reaches running pods only when they restart, and a
manifest whose image did not change leaves its Deployment unchanged. Restart
the workloads that read it after applying, then wait:

```sh
deploy/render.sh calls.yaml | kubectl apply -f -
kubectl rollout restart deployment/calls deployment/calls-egress -n "$SHOP_NAMESPACE"
kubectl rollout status deployment/calls -n "$SHOP_NAMESPACE" --timeout=300s
kubectl rollout status deployment/calls-egress -n "$SHOP_NAMESPACE" --timeout=300s
```

### Pin stateful data with hostPath and a node selector

A stateful workload keeps its data in a host directory on a labeled node, so
the data outlives the pods, a reset and a recreate:

```yaml
spec:
  template:
    spec:
      nodeSelector: {shop-data: "true"}
      containers:
        - name: db
          volumeMounts:
            - {name: data, mountPath: /var/lib/postgresql/data}
      volumes:
        - name: data
          hostPath: {path: /data/shop-dev/db, type: DirectoryOrCreate}
```

Give each environment its own directory. Keep hostPath directories outside
the paths that a recreate removes, such as `/var/lib/rancher/k3s` and
`/var/lib/kubelet`. A PersistentVolumeClaim of K3s's local-path storage is
different: a reset deletes the claim with its namespace and local-path deletes
its volume, and the volumes that a recreate keeps under
`/var/lib/rancher/k3s/storage` are not adopted by the new cluster.

### Expose host ports

TCP and UDP host ports work as in any K3s cluster, for example a media server's
ports:

```yaml
ports:
  - {name: rtc-tcp, containerPort: 7881, hostPort: 7881, protocol: TCP}
  - {name: rtc-udp, containerPort: 7882, hostPort: 7882, protocol: UDP}
```

TCP ports 80 and 443 are Traefik's on every node that runs a ServiceLB pod;
see [Ports 80 and 443](#ports-80-and-443). Preparation also refuses a host
whose K3s ports are taken; see
[Host prerequisites](k3s-bootstrap.md#host-prerequisites).

### Restrict traffic with NetworkPolicy

K3s's embedded network-policy controller, kube-router, enforces NetworkPolicy
objects, so a policy that admits only named pods takes effect:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: db
spec:
  podSelector:
    matchLabels: {app: db}
  policyTypes: [Ingress]
  ingress:
    - from:
        - podSelector:
            matchExpressions:
              - {key: app, operator: In, values: [api, worker, shop-migrate]}
      ports:
        - {protocol: TCP, port: 5432}
```

The kubelet's probes come from the node, which K3s's policies admit.

### What reset and recreate do to scripted objects

| Object a script made | After a reset | After a recreate |
| --- | --- | --- |
| Namespaced objects, NetworkPolicies and TLS Secrets included | Deleted with their namespace; in `default`, deleted except its bootstrap objects | Deleted with the old cluster |
| A `HelmChartConfig` in `kube-system` | Kept | Deleted with the old cluster; apply it again |
| Workloads with hostPath volumes | Deleted; the host directories keep their data | Deleted; host directories outside the removed paths keep their data |
| Node selectors | Deleted with their workloads; the next deploy's selectors match the kept labels | The new nodes carry only their declared labels until the script labels them again |
| Host ports | Released when the pods are deleted | Released with the old cluster |
| Node labels set by the script | Kept | Gone with the old nodes |
| Cluster-scoped objects | Kept | Deleted with the old cluster |
| Images in a node's containerd | Kept | Deleted |

Run the label step before the workloads that select on it, as the deploy
script above does, so a deploy after a recreate needs nothing else.

## Use K3s's packaged add-ons

K3s deploys four add-ons itself, from its packaged manifests, with images from
the `k3s-airgap` asset; only metrics-server is disabled. Broil installs none of
its own and deploys no add-on image. A project uses them as on any K3s
cluster. `create`'s `network` stage waits until they are ready; see
[Create and its stages](k3s-operations.md#create-and-its-stages).

| Add-on | What a project gets |
| --- | --- |
| CoreDNS | Cluster DNS at the declared `network.cluster_dns` address, for the cluster domain (`cluster.local` unless `network.cluster_domain` sets another) |
| local-path-provisioner | The default StorageClass `local-path`. A PersistentVolumeClaim with no class binds a directory under `/var/lib/rancher/k3s/storage` on the node that runs its pod. A recreate keeps that directory, and the new cluster does not adopt the old volumes |
| Traefik | The ingress controller, IngressClass `traefik`. An Ingress names `ingressClassName: traefik`, and its TLS Secret lives in the Ingress's namespace |
| ServiceLB | Publishes every LoadBalancer Service on the nodes' own addresses. Traefik's Service is one, so its `svclb-traefik-*` pods bind ports 80 and 443 on every node that has no taint they do not tolerate |

### Serve an Ingress through Traefik

The deploy script above serves the API through Traefik. Its Ingress names the
class `traefik` and the TLS Secret the script created:

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api
  namespace: ${SHOP_NAMESPACE}
spec:
  ingressClassName: traefik
  tls:
    - hosts: [${SHOP_APP_HOST}]
      secretName: shop-tls
  rules:
    - host: ${SHOP_APP_HOST}
      http:
        paths:
          - {path: /, pathType: Prefix, backend: {service: {name: api, port: {number: 8080}}}}
```

ServiceLB publishes Traefik on ports 80 and 443 of the member's `node_ip`, so
both environments' hosts, `app.dev.shop.test` and `app.ci.shop.test`, resolve
to that address. Traefik serves the Ingresses whose `ingressClassName` is
`traefik`; it does not route an Ingress of another class.

### Ports 80 and 443

Every untainted node answers on 80 and 443. A workload that asks for
`hostPort: 80` or `443` cannot schedule on a node where ServiceLB holds that
port. To keep Traefik off a node, give the member a `NoSchedule` taint in its
declaration; the members that serve ingress are not chosen in Broil's
configuration.

### Tune Traefik

Traefik's settings come from K3s's packaged Helm chart. A deploy script
changes them with a `HelmChartConfig` in `kube-system`, and K3s runs the chart
again with those values:

```yaml
apiVersion: helm.cattle.io/v1
kind: HelmChartConfig
metadata:
  name: traefik
  namespace: kube-system
spec:
  valuesContent: |-
    logs:
      access:
        enabled: true
```

```sh
kubectl apply -f deploy/traefik-config.yaml
```

A reset keeps `kube-system`, so the `HelmChartConfig` stays across resets. A
recreate starts with K3s's defaults, so the script applies it again. Broil's
`network` stage reads the add-ons' readiness and never their configuration, so
a tuned Traefik changes no Broil result.

### From haproxy-ingress

A cluster that disabled K3s's Traefik and ServiceLB may have run
haproxy-ingress instead. An Ingress that names the class `haproxy`, or relies
on haproxy annotations such as `haproxy-ingress.github.io/timeout-server`,
changes to `ingressClassName: traefik` and Traefik's own settings.

## Reset the target to empty

`reset` returns a live cluster to its state after create, without restarting
K3s. It deletes every namespace other than the kept ones and every object in
`default` other than its bootstrap objects, and keeps K3s, the system
namespaces with K3s's add-ons in `kube-system`, and every host's data, Broil's
BuildKit with its build cache and the images and containers of `broil nerdctl`
included. Run it from the target's origin environment, in two steps: the
observed plan lists exactly what goes, and the reset takes its approval
digest.

```sh
broil env dev broil k3s plan local --action reset --observe
broil env dev broil k3s reset local --approve sha256:a8973452b5d0fc22cfe189c34f52e99e34937d8c8d54455e2ca210b3ae193ff6
```

The plan, then the reset report, with other fields elided:

```text
action	"reset"
approval	"sha256:a8973452b5d0fc22cfe189c34f52e99e34937d8c8d54455e2ca210b3ae193ff6"
effects	[{"action":"delete-namespaces","image":null,"member":null,"release":null},{"action":"delete-default-objects","image":null,"member":null,"release":null}]
refusals	[]
reset	{"delete":{"namespaces":["shop-ci","shop-dev"],"objects":[{"kind":"Pod","name":"debug","namespace":"default"}]},"keep":{"namespaces":["default","kube-node-lease","kube-public","kube-system"],"objects":[{"kind":"ConfigMap","name":"kube-root-ca.crt","namespace":"default"},{"kind":"Service","name":"kubernetes","namespace":"default"},{"kind":"ServiceAccount","name":"default","namespace":"default"}]},"releases":[]}
deleted	{"namespaces":["shop-ci","shop-dev"],"objects":[{"kind":"Pod","name":"debug","namespace":"default"}]}
kept	{"namespaces":["default","kube-node-lease","kube-public","kube-system"],"objects":[{"kind":"ConfigMap","name":"kube-root-ca.crt","namespace":"default"},{"kind":"Service","name":"kubernetes","namespace":"default"},{"kind":"ServiceAccount","name":"default","namespace":"default"}]}
operations	[{"action":"reset","created_ms":1797928260000,"failure":null,"operation":"infra-operation-0508407a33632ff456525c374b7affde","outcome":"succeeded"}]
outcome	"succeeded"
pending	[]
releases	[]
view	"reset"
waited_ms	38400
```

Exit status 0 once every deleted namespace and object is gone; `waited_ms` is
the time they took to terminate. Here the reset deleted both environments'
application namespaces and the pod `debug`, started by hand in `default`.
`releases` and the effects' `image` and `release` fields keep their shape and
are always empty or null. A plan issues an approval whenever nothing refuses,
also when nothing would be deleted, so a script always runs the same two steps:

```sh
approval=$(broil env dev broil k3s plan local --action reset --observe --format json | jq -r .approval)
broil env dev broil k3s reset local --approve "$approval"
```

`reset` without `--approve` fails `broil: missing required k3s option --approve`.
The reset is recorded as one `reset` operation, in this order:

1. It revalidates the approved sets under the target lock: the observed
   deletion and kept sets must equal the approved plan exactly. Any
   difference, an approved namespace or object that is already gone included,
   refuses
   `broil: k3s reset: ownership: stale-approval (the observed plan changed, so run k3s plan local --action reset --observe)`.
   Only an entry that disappears after this check, while the reset deletes,
   counts as deleted.
2. It deletes every namespace other than the kept ones, in name order, with
   foreground propagation.
3. It empties `default`: every object of every namespaced kind that the API
   serves with `list` and `delete`, except Events, Endpoints and
   EndpointSlices, which follow their objects, and the bootstrap objects
   Service `kubernetes`, ServiceAccount `default` and ConfigMap
   `kube-root-ca.crt`.
4. It waits, within the target's step timeout, until each deleted namespace
   and object is gone. Broil never removes a finalizer and never force-deletes
   a pod. What is still present at the bound fails the reset with failure
   `timeout` and detail `terminating`, listed in `pending`: remove what holds
   each listed object's finalizers, then plan and reset again.

| Kept | Deleted |
| --- | --- |
| `kube-system`, `kube-public`, `kube-node-lease`, and `default` with its bootstrap objects | Every other namespace, with everything in it |
| K3s's CoreDNS, local-path-provisioner, Traefik and ServiceLB in `kube-system`, with any `HelmChartConfig` a script applied there | Every other object in `default` |
| Every cluster-scoped object other than a namespace: node labels, ClusterRoles, CRDs | PersistentVolumes of deleted claims, as their reclaim policy says; local-path deletes them |
| Host data: K3s, the datastore, images and hostPath directories | |
| Operation history | |

A namespace that an earlier Broil created for its own services, such as
`cert-manager` or `broil-registry`, is not kept: reset deletes it like any
other application namespace.

Objects that deploy scripts apply are outside Broil's records: reset deletes
them with their namespaces, and keeps the cluster-scoped ones and the node
labels that scripts set. The images stay in the node's containerd, so the next
deploy starts at once, and the hostPath directories that the workloads used
stay on the host with their data. Scripts that deploy two environments into
one namespace, such as `default`, share it outside Broil's checks, and one
reset empties both together.

The plan and the reset refuse before any effect without a published cluster,
`readiness: cluster (target local has no published cluster, so run k3s create local)`,
and when the deletion is too large for one reset,
`bound: size (target local has 1290 namespaces to delete, and one reset deletes at most 1024)`
or `bound: size (target local has 4100 objects to delete in default, and one reset deletes at most 4096)`.
An interrupted reset, after a lost connection, a deadline or a second
interrupt, reads `interrupted` with recovery `rerun`, and `recovery.command`
names `k3s plan local --action reset --observe`. It is finished by planning
again and resetting with the new approval: the namespaces it already deleted
change the plan, so the old approval refuses `stale-approval`. While another
Broil process runs a leaf of the target, reset refuses
`busy: lock (the target lock of local is held by another broil process, so let it finish, then run k3s plan local --action reset --observe again)`.

## Change the cluster

Members are joined, never drained, removed or replaced. A member declared
after creation, a changed address and every other change to a field that is
fixed at creation is a declaration change, which plain `create` refuses and an
approved [recreate](k3s-create.md#recreate-the-target) adopts. A machine that
must leave the cluster is taken out of the declaration and the target is
recreated. To join the declared members that a create did not reach, use the
[server](k3s-server-join.md) or [agent](k3s-agent-join.md) procedure.

For interrupted work, inspect [local records](k3s-operations.md#read-local-records)
and [finish the interrupted operation](k3s-operations.md#finish-an-interrupted-operation)
by running the command that its `recovery.command` names. There is no
force-clear, takeover or general repair command. Preserve records and locks
rather than trying to make an interrupted operation look absent. When the target cannot be recovered, an approved
[recreate](k3s-create.md#recreate-the-target) replaces it as a whole.
