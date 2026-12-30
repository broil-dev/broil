# Inspect K3s target declarations

Use Broil configuration inspection to review a cluster's declared members,
network and credential references before preparing its hosts. This guide
covers declaration inspection. For what a host must provide and how bootstrap
assets are selected and verified, see
[prepare K3s hosts and bootstrap assets](k3s-bootstrap.md). For existing
operation records, see [operation records and recovery](k3s-operations.md).
For a task path, use [create a target](k3s-create.md), then
[inspect and manage it](k3s-manage.md), which also shows how a project
[deploys with its own scripts](k3s-manage.md#deploy-with-your-own-scripts).
To join individual members of an existing Broil-owned cluster, see
[join the next server](k3s-server-join.md) and
[join declared agents](k3s-agent-join.md).

A **target** describes one cluster within an environment. Its **members** refer
to machines in that environment's remote inventory; each member has a server
or agent role and a Kubernetes node name. A supported declaration has one or
three servers, with additional agents when needed. K3s runs its own packaged
CoreDNS, local-path-provisioner, Traefik and ServiceLB on the cluster; Broil
installs no add-on, registry or certificate service of its own.

Credentials appear only as **protected references**, such as
`{set: example/lab, key: server-token}`. `set` names a store-relative secret set;
`key` is a literal key in that set. The server and agent tokens use separate
references. See the [secret-store guide](secrets.md) for storing the
corresponding values.

## Inspect the example

Start from the source repository root with a built or installed `broil` binary.
The [example project](examples/k3s/README.md) contains one server. Its
addresses and paths are illustrative; no remote services or private keys are
needed for these commands.

```sh
broil --file docs/examples/k3s/broil.yaml get --json cfg environments.lab.k3s
broil --file docs/examples/k3s/broil.yaml get --json cfg environments.lab.k3s.demo.members
```

The first result contains the `demo` target. The second shows its member's
machine, role, node name and network address. Inspection loads the selected
file and its fragments, resolves `$extends`, and validates declarations. It
does not open referenced assets or secret stores, select credentials, contact
endpoints or create cluster state. The active environment does not change
these explicit inspection paths.

Optional mapping sections appear as empty objects when absent or null.
Operational defaults, such as timeouts, do not appear unless declared. A valid
projection establishes configuration syntax, not host availability, credential
validity, ownership or support for a particular execution profile.

## Organize your declaration

Place targets under `environments.<environment>.k3s.<target>`; a root `k3s`
section is invalid. Give each member a unique machine reference, node name and
IPv4 address. API and registration endpoints require HTTPS and explicit ports,
and their hosts must appear in the API certificate names.

| Key | Required | Meaning |
| --- | --- | --- |
| `version` | yes | The K3s release, `v1.36.4+k3s1`; it must equal the bootstrap index's version |
| `members` | yes | 1 to 128 servers and agents in order; the first member is a server, and a target has one or three servers |
| `api` | yes | `{endpoint, tls_sans}`: the HTTPS API endpoint with an explicit port, and the names and addresses its certificate carries |
| `registration_endpoint` | yes | Where joining members reach the first server |
| `network` | yes, the first three | `{pod_cidr, service_cidr, cluster_dns, cluster_domain, flannel}`: non-overlapping pod and service ranges, the CoreDNS service address inside the service range, an optional cluster domain and `flannel: vxlan` |
| `credentials` | yes | `{server_token, agent_token}`, each a protected reference |
| `privilege` | no | The privilege profile on every member's machine |
| `agent_wave_size` | no | How many agents join at once, 1 to 16 |
| `operation_timeout` | no | The scheduling bound of a leaf and the bound of each call, up to 24 hours |
| `step_timeout` | no | The bound of each step and wait, up to 2 hours |

A member has `machine`, `role` (`server` or `agent`), `name` (a lowercase DNS
node name), `node_ip`, `interface`, and optionally `labels` and `taints`, all
fixed at creation. A tainted node gets no ServiceLB pod unless the taint is
tolerated, so a `NoSchedule` taint keeps Traefik off it.

A target declares nothing about the K3s files it installs. Broil carries the
location, size and SHA-256 of each of them in its bootstrap index, `k3s
provision` downloads them into each machine's host cache, and create copies
them from there; see
[Prepare K3s hosts and bootstrap assets](k3s-bootstrap.md#the-bootstrap-assets).

If inspection fails, use the reported configuration path to correct the
declaration, then repeat the same command. All declarations are validated,
including those outside the inspected target. Missing machine or endpoint
references are checked when an operational caller selects that target; they do
not require file or network access during inspection.

### Removed keys

No other key is accepted. Broil runs no program of its own on hosts and needs
no Python there, so a project pastes nothing into `remote.scripts`. A config that still sets a key
that earlier Broil versions accepted fails when it loads, with the unknown-key
error naming the first such key in file order at its full path, and exits 1:

```text
broil: unknown config key environments.dev.k3s.local.infrastructure
broil: unknown config key environments.dev.k3s.local.backup
broil: unknown config key environments.dev.k3s.local.registry
broil: unknown config key environments.dev.k3s.local.node_registries
broil: unknown config key environments.dev.k3s.local.lifecycle_script
broil: unknown config key environments.dev.k3s.local.bootstrap
broil: unknown config key environments.dev.applications
```

Every command that loads the project config fails this way, `broil run` and
`broil get` included; `broil help`, `broil version` and `broil nerdctl` still
work. Remove the key. A `remote.scripts` entry that held the pasted control
body is an ordinary remote script once `lifecycle_script` is gone, so it may
stay or go. The `bootstrap` key is refused whatever it holds; the manifest
file and the bundle directory it named are ordinary project files that Broil
never reads, and can be deleted. A target that an earlier Broil created also
needs one recreate; see
[Move a target to this Broil](k3s-create.md#move-a-target-to-this-broil).

## Share a machine and a target between environments

Two environments can share one machine and one K3s target, for example `dev`
and `ci` on one development VM. Declare the machine and the target in one
environment and let the other extend it:

```yaml
environments:
  dev:
    env_vars:
      SHOP_ENV: dev
      SHOP_NAMESPACE: shop-dev
      SHOP_APP_HOST: app.dev.shop.test
    scripts:
      deploy: deploy/deploy.sh
    remote:
      defaults:
        canonical_auth: vm-key
        provision: {profiles: [base]}
      machines:
        vm: {address: 127.0.0.1}
    k3s:
      local:
        version: v1.36.4+k3s1
        members:
          - {machine: vm, role: server, name: vm-1, node_ip: 10.10.20.5, interface: eth0}
        api:
          endpoint: https://k3s.shop.test:6443
          tls_sans: [k3s.shop.test, 10.10.20.5]
        registration_endpoint: https://10.10.20.5:6443
        network: {pod_cidr: 10.42.0.0/16, service_cidr: 10.43.0.0/16, cluster_dns: 10.43.0.10}
        credentials:
          server_token: {set: shop/dev, key: server-token}
          agent_token: {set: shop/dev, key: agent-token}
        privilege: root
  ci:
    $extends: environments.dev
    env_vars:
      SHOP_ENV: ci
      SHOP_NAMESPACE: shop-ci
      SHOP_APP_HOST: app.ci.shop.test
```

The root `remote` definitions (the `vm-key` authentication profile with a key
file that has no passphrase, the `root` privilege profile with passwordless
sudo and the `base` provisioning profile) are elided.

An environment that inherits a machine unchanged through `$extends` shares
that machine with the environment it extends: both declarations are one
machine. A target that it inherits unchanged, whose member machines it all
shares, is likewise one target. The environment that declares them, here
`dev`, is their **origin environment**. Everything else stays per environment,
as `$extends` gives it: env vars, scripts, secrets configuration and image
declarations. `ci` above overrides only env vars, so its `deploy` script is
`dev`'s script run with `ci`'s values.

| What `ci` declares or inherits | Result |
| --- | --- |
| `remote.machines.vm` inherited with no `ci` key at or below it, and the same effective route | `dev`'s machine `vm`, shared. `remote list` in `ci` lists it, and one `remote trust` in `dev` serves `ci` |
| `k3s.local` inherited with no `ci` key at or below it, every member machine shared | `dev`'s target `local`, shared |
| A key set in `ci` at or below `k3s.local`, its machines shared | Rejected at config loading |
| A key set in `ci` at or below `remote.machines.vm` | `ci`'s own machine. With `dev`'s route it is rejected as a duplicate route |
| `vm` inherited unchanged, but `ci`'s `remote.defaults` give it another port or route | `ci`'s own machine on another route, not shared |
| The same machine copied into `dev` and `ci` from `remote.machine_templates` | Not shared, because a template has no origin environment; rejected as a duplicate route |
| A chain, `qa` extending `ci` extending `dev` | The origin is the environment of the first real declaration, `dev` |

To share only the machine and the target, and none of `dev`'s other keys,
extend those two mappings:

```yaml
  ci:
    remote: {$extends: environments.dev.remote}
    k3s: {$extends: environments.dev.k3s}
    env_vars:
      SHOP_ENV: ci
      SHOP_NAMESPACE: shop-ci
      SHOP_APP_HOST: app.ci.shop.test
    scripts:
      deploy: deploy/deploy-baked.sh
```

Each of these exits 1 at config loading, before any command runs:

```text
broil: k3s config value at environments.ci.k3s.local.step_timeout must be inherited unchanged from environments.dev.k3s.local, because ci shares target local with dev
broil: remote machines environments.dev.remote.machines.vm and environments.ci.remote.machines.vm resolve to the same route
```

The first names the first key that `ci` sets below the shared target. The
second is the duplicate-route error for a `ci` override at or below `vm` that
keeps `dev`'s route.

A shared target has one declaration, one owner, one scope and one claim per
host, all of its origin environment. Its operation records, locks, store
limits, approvals and protected references (the server and agent tokens) are
the origin's, and reports of target leaves carry the origin's scope from
either environment. `show` and `list` name the origin:

```console
$ broil env ci broil k3s show local
origin	"dev"
scope	{"environment":"dev","hash":"608d268d97fa3f4aca06741d78e6239fe06b4f46c2ae3937171a1ec4296bc7f4","project":"/srv/shop","target":"local"}
```

The other fields are elided here. From either environment run `list`, `show`,
`plan` without `--observe`, `access check`, `access export`, `operation list`
and `operation show`. Only from the origin run `provision`, `create` with or
without `--recreate`, `reset`, `node join`, `node join-agents` and every
observed plan. From `ci` each
refuses before any effect:

```console
$ broil env ci broil k3s plan local --action reset --observe
broil: k3s plan: configuration: origin (environment ci shares target local from environment dev, so run this leaf in environment dev)
```

`broil run` gets the active environment's env vars, so one deploy script
deploys `dev` into `shop-dev` and `ci` into `shop-ci` on the same cluster; see
[Deploy with your own scripts](k3s-manage.md#deploy-with-your-own-scripts).
Broil does not compare Ingress hosts across environments: give each
environment its own hosts through its env vars, as above. Objects that scripts
apply are outside Broil's records and checks. Scripts that deploy both
environments into one namespace share it outside Broil's checks, and one
[reset](k3s-manage.md#reset-the-target-to-empty) empties both together.

## Run the lifecycle from scripts

The examples use the declaration above: environments `dev` and `ci`, machine
`vm` and target `local`. The [reference example](examples/reference/README.md)
is a complete project of that shape, from a fresh VM to a recreated cluster.

Lifecycle commands run from the origin environment, `broil env dev`. Broil
uses key-based canonical SSH access with an enrolled host key and a non-PTY
privilege route; see [Remotes](remotes.md). Every lifecycle leaf that removes
or deletes takes the approval digest of its observed plan, so a script runs
two steps:

```sh
approval=$(broil env dev broil k3s plan local --action reset --observe --format json | jq -r .approval)
broil env dev broil k3s reset local --approve "$approval"
```

Broil does not provide the following. A deploy script covers the first five,
as the [script recipes](k3s-manage.md#deploy-with-your-own-scripts) show:

| Not provided | Instead |
| --- | --- |
| Ordered release phases | The script applies stateful workloads first and waits with `kubectl rollout status` or `kubectl wait` |
| Migration Jobs | The script runs a one-off migration pod from a pinned image |
| TLS Secrets from Vault, and their renewal | `kubectl create secret tls ... --dry-run=client -o yaml \| kubectl apply -f -` from files |
| Restarting pods when a ConfigMap changes | `kubectl rollout restart` after the apply |
| Node labels changed after creation | `kubectl label node`, or declared `members[].labels`, fixed at creation |
| A `broil kubectl` wrapper | `/usr/local/libexec/broil-k3s kubectl` with the exported kubeconfig and `K3S_CONFIG_FILE` naming a path that does not exist |
| A CoreDNS domain rewrite | K3s's CoreDNS runs with its packaged configuration |
| State outside the checkout | Records live in the project's `state/`: keep the checkout, and do not remove `state/` with `git clean -x` |
| A leaf that uninstalls a cluster without creating it again | `create --recreate` removes it and creates it again |
| Draining, removing or replacing a member | Change the declaration and recreate the target |
| A command for VMs | A development VM is one declared machine; the [VM image and session sequence](k3s-create.md#build-a-vm-image-and-start-a-session) uses generic commands |
| Detecting changes that root makes on a host | Broil trusts the SSH account and the privilege route it drives. K3s's unit guard compares only the bytes of the executable, its configuration and the unit; when someone else may have changed a host as root, recreate its target |

## Build and run the project's images

`broil k3s provision` also installs a pinned nerdctl and Broil's BuildKit,
which starts with K3s. A target that an earlier Broil created holds another
action profile, so provision refuses it with `ownership: claimed` and names a
recreate. Recreate it once, then build again, because a recreated node starts
with no images. Later upgrades of Broil with the same profile need no
recreate.

This example project has its images in two groups, `ci_base` and `ci`. Each
image's key is the directory holding its Dockerfile. `root_context: repo-root`
passes the project root to every build as the context `repo-root`, so the
Dockerfiles copy shared code with `COPY --from=repo-root`, and one base image
builds `FROM broil/baseimage`. Its `broil.yaml` declares them once:

```yaml
local_images:
  root_context: repo-root
  registry.example.com/images/baseimage: {groups: [ci_base]}
  registry.example.com/images/sharedlib: {groups: [ci_base]}
  # ... the other ci_base images ...
  registry.example.com/services/web:     {groups: [ci]}
  registry.example.com/services/worker:  {groups: [ci]}
  # ... the other ci images ...
```

One command builds every image into K3s's containerd:

```sh
broil image build ci_base ci
```

The test scripts run the built images with `broil nerdctl`:

```yaml
scripts:
  test_unit: |
    set -euo pipefail
    broil nerdctl run --rm --tmpfs /tmp:rw,exec,size=2g registry.example.com/tests/test_unit bash /work/tests/test_unit/test.sh "$@"
```

The manifests name the built images:
`image: ${REGISTRY_URL}/services/web:${IMAGE_TAG}` with
`imagePullPolicy: IfNotPresent`, rendered with
`REGISTRY_URL=registry.example.com` and the tag `latest`. To build under
another tag, such as one per pull request, run
`broil image build ci --tag <tag>` and render the manifests with that tag. The
kubelet finds the image that `broil image build` wrote into its store, with no
registry. A rebuilt `latest` leaves the Deployment unchanged, so the deploy
script runs `kubectl rollout restart` after the apply. Built images exist only
on the machine that built them, so a cluster with more than one member pushes
them with `broil image build ... --push <host>` to a registry the project
runs. The project's Ingresses name `ingressClassName: traefik`.
See [Build into K3s's containerd](images.md) for
the order of builds, the output and every error.
