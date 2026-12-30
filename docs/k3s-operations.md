# Inspect and recover K3s operation records

For a task path, start with [create](k3s-create.md) or
[manage](k3s-manage.md). This page is the detailed reference for `create`'s
stages, administrator access, operation records, their caps and their
recovery.

Operation records explain what Broil intended and what it observed. They live
on the controller only: hosts keep no record of Broil's steps. An operation
that stopped part way is `interrupted`, and running the same leaf again
finishes it.

Use `plan` to preview the declared work and `create` to prepare and join
members and wait until K3s's packaged add-ons are ready; see
[Create and its stages](#create-and-its-stages). Target and operation
inspection, [ordered server joins](k3s-server-join.md),
[agent joins](k3s-agent-join.md), `reset` and `create --recreate` are also
available. Upgrades, backups and member maintenance are not provided: a target
changes through a recreate.

Each recording call records one operation of an internal action. Host
preparation records `prepare-hosts`, the first server `create-server`, an
additional-server join `join-server`, an agent join `join-agent` (a
`join-agents` batch records one operation per selected agent and a durable
gate before the next wave), the readiness stage `reconcile-network`, and a
reset `reset`. The first server's initial tokens record `prepare-state`. The
internal, CI-qualified `prepare-server-inputs` operation also appears here: it
writes a later server's token files and does not join that server; that
server's join later finds them present with the same bytes.

## Create and its stages

`create` operates on every member of one declared target. Before executing,
complete [host preparation prerequisites](k3s-bootstrap.md#host-prerequisites),
configure trusted SSH access and the target's privilege route, run
`k3s provision`, which fills each member's host cache with the pinned K3s
files, and supply the referenced tokens.

From your configured project root, replace `lab` and `demo` with the selected
environment and target. First preview the complete intended resource list:

```sh
broil env lab broil k3s plan demo --action create --format json
broil env lab broil k3s plan demo --action create --observe --format json
```

The first command reads declarations only. It shows configured resource names,
credential references and unopened file paths; generated identities and live
readiness remain unknown. `--observe` adds separately labelled recorded facts
and current member ownership/identity reads. It creates no operation or lock
and does not inspect live component readiness. One unreachable member does not
hide the others; an incomplete observation exits 1. Neither preview issues an
approval digest. Join-only previews use `--action node-join --member NAME` or
`--action node-join-agents` and include no other stage.

Once the prerequisites and preview match your intended target, run:

```sh
broil env lab broil k3s create demo --non-interactive --format json
```

The stages run in this order, each over the members it names:

| Stage | Calls | When | Wait and bound |
| --- | --- | --- | --- |
| `hosts` | `prepare_hosts`: host checks, the `tools` and `bootstrap-cache` checks among them, then the machine claim, and `k3s-airgap` copied from each member's host cache straight into K3s's images directory `/var/lib/rancher/k3s/agent/images/`; it downloads nothing | always | none |
| `first-server` | initial input if needed, `create_first_server` | always | none |
| `servers` | `join_server` for servers 2 and 3, in order | three servers | none |
| `agents` | `join_agents` in waves of `agent_wave_size` | agents declared | none |
| `network` | `reconcile_network` | always | services and storage ready, 15 minutes |

K3s starts on every server with `--disable=metrics-server` only, so K3s
deploys its packaged CoreDNS, local-path-provisioner, Traefik and ServiceLB
itself, from the images of the `k3s-airgap` asset that preparation placed on
each member. The `network` stage changes nothing. Each call inspects every
member for Flannel, kube-proxy and the network-policy controller, then reads
seven objects by name through the API on the first server:

| Object | Ready when |
| --- | --- |
| Deployment `kube-system/coredns` | Its observed generation is current and every replica, at least one, is available |
| Deployment `kube-system/local-path-provisioner` | As above |
| Deployment `kube-system/traefik` | As above |
| DaemonSet `kube-system/svclb-traefik-<uid8>`, ServiceLB's DaemonSet for the Service `traefik` | Its observed generation is current, and it is scheduled on at least one node and ready and available on every node that schedules it |
| Job `kube-system/helm-install-traefik-crd` | Its `Complete` condition is `True` |
| Job `kube-system/helm-install-traefik` | As above |
| StorageClass `local-path` | Present and the default class |

`readiness.services` is `ready` once DNS and ingress are: CoreDNS, Traefik,
the ServiceLB DaemonSet and both Traefik install Jobs. `readiness.storage` is
`ready` once local-path is: its Deployment and the default StorageClass. Below
that, a fresh call follows after 10 seconds, doubling to at most 60 seconds,
until the 15-minute bound. While Flannel, kube-proxy or the network-policy
controller is still starting on a member, the call refuses with detail
`settling` and create retries it within the same bound. Every member is
inspected first, so a route conflict, capacity or other host problem on any
member stops at once. Broil reads the add-ons' readiness only, never their
configuration: a Traefik tuned with a `HelmChartConfig` changes no result.

Exit 0 means every stage reached its completion requirement. Host and
membership stages confirm their own preparation and membership contracts; the
`network` stage confirms the add-ons above. It does not establish application
health. The report lists stages, affected members, exact operation IDs and
each call's separate evidence. `recorded` counts distinct operations;
`possibly_recorded` names uncertain publications. Use `operation show` for
full history. JSON and table carry the same facts,
limited to one complete 4 MiB report; oversized output refuses instead of
truncating evidence.

`operation_timeout` bounds new call and wait scheduling. A call already running
keeps its own full operation timeout, so the command can overrun by one call.
The first SIGINT or SIGTERM stops further scheduling and prints
`broil: k3s create: stopping after the work in progress. Interrupt again to cancel it`
while the current call finishes, including its internal operations. A second
signal cancels that call, which leaves that operation `interrupted`. A signal
after all required work finishes preserves the result. A secret reader may independently stop on the first signal.

A stop exits 1 with one recovery choice:

| Choice | When |
| --- | --- |
| `none` | Every stage succeeded |
| `rerun` | An interrupted operation, a scheduling stop, a deadline, an expired wait, a host lock held by another Broil process, or another known refusal or settled failure, after its named cause is fixed. `operation` and `subject` name the operation and the member whose step stopped |
| `provision` | A member lacks a tool of [the tool table](k3s-bootstrap.md#tools-broil-runs-on-hosts), or its host cache lacks `k3s` or `k3s-airgap` or holds a wrong one, so the `hosts` stage's `tools` or `bootstrap-cache` check failed before any write, or the copy from the cache read bytes that differ from the pin; or a recreate's provision stage failed. The subject is the member: run `k3s provision <target>`, then `k3s create <target>` |
| `recreate` | A host holds a foreign K3s or Broil residue without a claim, so the `hosts` stage's foreign-installation check failed; or the store is full |
| `operator-recovery` | An ownership refusal before a record |

| Detail | Failure | What happened | Next step |
| --- | --- | --- | --- |
| `settling` | `readiness` | Flannel, kube-proxy or the network-policy controller did not settle on a member within 15 minutes | Rerun once the member's network starts |
| none, the stage waiting | `readiness` | Services or storage stayed below ready at the bound, so an add-on Deployment, the ServiceLB DaemonSet or a Traefik install Job did not finish | Rerun once the add-on runs; `kubectl -n kube-system get pods` shows which |
| `tools` | `readiness` | The `hosts` stage's tools check failed on a member before any write; its observed `missing_tools` fact names each missing tool's `path` and `package` | Run `k3s provision`, which refuses `readiness: tools` with the packages to add through `remote provision`, then `create` again |
| `bootstrap-cache` | `readiness` | The `hosts` stage's `bootstrap-cache` check failed on a member before any write; its observed `cache` fact names each file's path with status `absent` or `differing` | Run `k3s provision`, then `create` again |
| `asset` | `integrity` | The `hosts` stage's copy of `k3s-airgap` from a member's cache into K3s's images directory read bytes whose size or SHA-256 differs from the pin; the operation settles `failed` | Run `k3s provision`, which names the wrong cache entry to delete, then `create` again |
| `writer` | `busy` | A member's host lock stayed held by another Broil process past 30 seconds, and the operation failed with no effect on that member; the stage row names the member | Let that process finish or stop it, then run the same leaf again |
| none, outcome `interrupted` | `transport`, `timeout` or `cancelled` | A step stopped part way: the connection to a host failed, the step's deadline passed, or a second interrupt cancelled it | Run the same leaf again: it checks the hosts and does only what is missing |

A repeat `create` observes existing installations and appends observations to
host preparation without copying assets again. After an interrupted `create`,
the repeat finishes what the interrupted run left, because each step checks
the hosts first and does only what is missing. The original owner fixes the whole
declaration: changing a referenced path, member or endpoint refuses ownership
even when the changed field belongs to a later stage. A clean prerequisite
refusal still fixes that declaration. Fix host conditions without editing the
target, then rerun. A changed declaration refuses
`configuration: declaration (<field> of target <target> changed since creation, so run k3s plan <target> --action recreate --observe)`,
naming the first changed field. An approved
[recreate](k3s-create.md#recreate-the-target) adopts it by creating the target
again; otherwise a new target's hosts must be unclaimed and its endpoints must
not overlap another declared target's. This version cannot replace the
recorded owner in place.

Every recording call consumes one of the target's 16,384 operation records: a
one-server create records three operations, and readiness re-observations add
more. Nothing is removed except by an approved recreate; see
[Operation history and its caps](#operation-history-and-its-caps).

## Check and export administrator access

`access check` verifies the existing managed administrator access live, and
`access export` writes it to a new private file. Both use Broil's existing
managed administrator access and verify the cluster and first-server identity.
Neither can refresh missing or expired access or fall back to K3s's raw or
default kubeconfig.

```sh
broil env lab broil k3s access check demo --format json
```

`access check` exits successfully only after verifying the existing managed
access live. Inspect the report's `access`, `observations` and `failure` fields.
Live observations and recorded configurations have separate source/time labels.
An inspection can complete with known non-readiness; missing required evidence
produces a nonzero exit. It writes no kubeconfig. A target with no published
cluster reports recovery `create`.

### Export administrator access deliberately

Exported access carries the existing administrator credential's privileges and
expiry. It is a reusable private file, with no reduced role or Broil-managed
revocation/renewal. You are responsible for its use, protection, copies and
backups. Deleting one file does not revoke any copy. Export does not change
`KUBECONFIG`, the default context, or an existing file.

Choose a new destination under an existing, invoking-user-owned directory with
mode `0700`. Its ancestors must be trusted directories without symlinks or
untrusted write access; avoid shared temporary directories. For example, on the
Linux controller, create a new private directory under your home directory:

```sh
mkdir -m 700 "$HOME/broil-access"
broil env lab broil k3s access export demo --output "$HOME/broil-access/demo.yaml" --format json
```

Success requires a complete verified snapshot, atomic publication as a new
`0600` file, and durable filesystem checks. The report's `export.publication`
is `published` on success. Existing files and competing entries are preserved;
Broil creates no parent directory and chooses no alternate output path.

On failure, inspect `export.publication`, `export.temporary_residue` and
`recovery` before acting. An `unknown` publication or reported temporary may
still hold protected material. Keep it private and resolve the reported path;
do not assume cancellation removed it or retry over an existing file. An
expired, changed or unavailable remote access source refuses without exporting.
Filesystem calls may finish late; neither cancellation nor deletion guarantees
secure erasure.

## Understand the record

A [target](k3s.md) is a declaration in one environment. An **owner** identifies
the particular installation recorded for that target. A matching target name
alone does not establish ownership of a machine or its data.

An **operation** retains its original request, including the complete member
selection, and one step record per host procedure it ran, in order, each with
the facts that procedure observed. A later run records operations of its own;
it never edits an earlier request or erases earlier observations.

**Interrupted** means a step stopped part way: the connection to a host
failed, a deadline passed, or a second interrupt cancelled the step, so the
step may or may not have finished on the host. An operation whose Broil
process ended before it recorded the end reads `interrupted` too, once no
Broil process holds the target lock. Records prove nothing on a host and grant
nothing: a rerun decides only from a fresh inspection of the hosts. Recorded
success also does not prove that a cluster or service is healthy now.

A `reconcile-network` record holds one `network-observation` per member's host
inspection and one `addon-observation` with the seven objects above, each
`{kind, namespace, name, state}` with state `ready`, `not-ready` or `absent`,
and the call's `services` and `storage`. When the Service `traefik` is absent,
the DaemonSet row is `absent` with a null name.

## Operation history and its caps

Every operation record stays until an approved recreate deletes it. A target
holds at most 16,384 operation records, and none is reserved. Hosts hold no
attempt records, so no host has a cap of its own. Nothing is deleted
automatically, and no leaf deletes history except
[`create --recreate`](k3s-create.md#recreate-the-target).

Every K3s report that loads the target's state carries `store`, for example:

```json
{"limit":16384,"operations":15812,"release_limit":16384,"releases":0,"warning":true}
```

`warning` turns true at 90% of either cap. `releases` counts the release
records that an earlier Broil left, 0 for a target that this Broil created,
until a recreate deletes them. Before its first record, each lifecycle leaf
checks that its whole workflow fits: `reset` one operation, `create` every
operation its plan lists, and `node join` and `node join-agents` every
operation their plan lists. Without room it refuses and names a recreate, with
recovery `recreate`:

```text
broil: k3s create: bound: store-full (target local holds 16370 of 16384 operation records and create needs 20, so run k3s plan local --action recreate --observe)
```

A rerun of an interrupted leaf needs room for its own new operations like any
other call.

A recreate records nothing for its removal, so a full store can always be
recreated. A development VM recreates often; a long-lived target reaches the
90% warning after about 14,700 recorded calls.

### Records of an earlier Broil

Records that an earlier Broil wrote, with stages and actions that no longer
exist, are still listed by `operation list` and shown by `operation show`, with
their observations as they were recorded. This Broil writes, extends and
completes none of them, and a recreate deletes them all. An earlier operation
whose outcome was unknown, or whose completion or cleanup was unknown, reads
`interrupted` with recovery `rerun`, and its retry proposal is no longer
shown. For an earlier Broil's action that this Broil has no leaf for,
`recovery.command` names `k3s plan <target> --action recreate --observe`. A
target that an earlier Broil created needs the
[recreate that moves it to this Broil](k3s-create.md#move-a-target-to-this-broil)
before any rerun.

An earlier Broil could remove settled history with its own cleanup
command. When it left such a cleanup unfinished, every leaf of the target
except the reads, `plan --action recreate` and an approved `create --recreate`
refuses, with recovery `recreate`:

```text
broil: k3s create: busy: prune (an earlier Broil left a history cleanup unfinished, so run k3s plan local --action recreate --observe)
```

The approved recreate deletes the unfinished cleanup with the rest of the
target's records.

## Read local records

Start in the selected Broil project with a configured K3s target, in its
environment: `broil env lab broil ...`, or the `broil env lab` shell. The
following examples use environment `lab` and target `demo`; replace them with
names from your declaration. Use `--file` before the command when selecting a
particular configuration file.

```sh
broil env lab broil k3s list --format json
broil env lab broil k3s show demo --format json
broil env lab broil k3s operation list demo --format json
```

The first two commands inspect declarations. `list` and `show` also name the
target's `origin`, the environment that declares it, which differs from the
active environment on a
[shared target](k3s.md#share-a-machine-and-a-target-between-environments);
`show` reads the owner record for `recreated`, null unless a recreate created
the target. A target with no published cluster reports recovery `create`.
Operation list reads existing records under the selected project's
`state/infrastructure/targets/` directory. These commands do not acquire
credentials, contact members or create state. An empty operation list means
there are no recorded operations for that scope; unsafe or incomplete state
produces an error instead of an empty result.

Copy an operation ID from the list before requesting its full record:

```sh
broil env lab broil k3s operation show demo OPERATION_ID --format json
```

Replace `OPERATION_ID` with the complete recorded `infra-operation-…` identifier.
Inspect `outcome`, `failure`, the step observations and `recovery`. A successful `show` command can display a failed
historical operation. List returns at most the newest 100 summaries and reports
`truncated` when more exist. Full reports refuse oversized output before writing
it. JSON and table output contain the same public facts.

No settled-history gate exists: an interrupted or failed operation blocks no
later leaf. Each leaf's own checks refuse what is not ready yet; for example
`reset` on a target whose create was interrupted before its cluster was
published refuses `readiness: cluster`. While another Broil process runs a
leaf of the same target, `provision`, `create`, `reset` and the node leaves
refuse with their own command:

```text
broil: k3s create: busy: lock (the target lock of local is held by another broil process, so let it finish, then run k3s create local again)
broil: k3s reset: busy: lock (the target lock of local is held by another broil process, so let it finish, then run k3s plan local --action reset --observe again)
```

## Finish an interrupted operation

An interrupted operation is finished by running the leaf that recorded it
again: every step inspects the hosts first and does only what is missing, so
the rerun completes what the interrupted run left. `operation show` names that
leaf in `recovery.command`, and `recovery.choice` is `rerun`:

```sh
broil env lab broil k3s operation show demo OPERATION_ID --format json
broil env lab broil k3s create demo --non-interactive --format json
```

`recovery` is `{choice, command}`. `choice` is `none` or `rerun`; it is
`rerun` for an `interrupted` operation and for one that failed `busy` because
a host's lock stayed held. `command` is null for `none`, and for `rerun` the
K3s command that finishes the operation:

| Action | `recovery.command` |
| --- | --- |
| `prepare-hosts`, `prepare-state`, `create-server`, `prepare-server-inputs`, `reconcile-network` | `k3s create <target>` |
| `join-server` | `k3s node join <target> <member>` |
| `join-agent` | `k3s node join-agents <target>` for an agent of a wave, otherwise `k3s node join <target> <member>` |
| `reset` | `k3s plan <target> --action reset --observe`, because a reset runs again with a new approval |
| An earlier Broil's action this Broil has no leaf for | `k3s plan <target> --action recreate --observe` |

The rerun records operations of its own, and the interrupted one stays in the
history as `interrupted`. When a rerun cannot finish, for example because a
host was rebuilt meanwhile, its report names a recreate, and the recreate
deletes the interrupted operation with the rest of the records. There is no
`operation resume` or `operation retry`: both are unknown commands.

A Broil process holds each member's host lock while it changes that host, and
the lock names no operation. A leaf that finds a host's lock held for more than
30 seconds refuses before it records an operation, or, once recorded, fails
its operation with failure `busy` and detail `writer`:

```text
broil: k3s create: busy: writer (the host lock of vm is held by a running broil process, so let it finish or stop it, then run k3s create local again)
```

Let that process finish or stop it, then run the same leaf again. Do not
delete lock files or operation directories. There is no force-clear or
takeover command.

## Upgrade Broil

A target's records, on the controller and on its hosts, bind the action
profile's SHA-256 and never Broil's own code. An upgrade of Broil that keeps
the profile keeps every target working, with no recreate. An upgrade that
changes the profile, by a new pin or a new `layout`, needs one approved
[recreate](k3s-create.md#move-a-target-to-this-broil) per target, and
`k3s provision` names it with its `ownership: claimed` refusal; the Broil
release's CHANGELOG entry says so. A target that the earlier Python-based
Broil created holds a profile with `bodies`, so it needs that recreate once.
This Broil lists and shows an earlier Broil's records but reruns none of them.
A new target with this Broil instead needs another target name, because the
name selects the target's local records, and unclaimed hosts, as for any
[new target](k3s-create.md#establish-the-target-and-its-prerequisites).
