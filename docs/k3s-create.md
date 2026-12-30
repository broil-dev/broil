# Create a K3s target

Use this guide to turn a prepared declaration into a Broil-owned cluster.
Broil records which hosts and cluster identities it owns, so later commands
can observe the same resources and refuse foreign or changed ones. Start with
a declaration preview before making any remote change.

This guide is for a Linux operator familiar with SSH and K3s. Run commands in
Bash on the Linux x86_64 controller where Broil is installed, from your configured
project root. The examples use environment `lab` and target `demo`, or the
[shared declaration](k3s.md#share-a-machine-and-a-target-between-environments)
with environments `dev` and `ci` and target `local`; replace them with your
own declared names. Each command names its environment with
`broil env <environment>`, or runs in a `broil env <environment>` shell. The
[source example](examples/k3s/README.md) is an inspection example, not a
ready-to-run cluster.

## Establish the target and its prerequisites

A **project** is the directory containing the selected `broil.yaml` or
`broil.yml`. An **environment** owns a remote machine inventory and named K3s
**targets**. A target describes one cluster; its **members** name machines in
that inventory and assign each a server or agent role. A target has one or
three servers.

Decide these declarations before creation. Members, endpoint origins and
credential references enter recorded identities. Editing them later is not an
in-place migration: Broil refuses changed ownership inputs, and only an
approved [recreate](#recreate-the-target) adopts them by creating the cluster
again. An existing K3s installation cannot be adopted by deleting Broil's
records.

Supply the following before continuing:

- **Matching executable and assets.** Use the Broil binary, which carries its
  matching action profile and bootstrap index. This profile uses
  K3s `v1.36.4+k3s1` on Ubuntu 24.04, systemd, amd64 nodes. Every member needs
  the pinned `/usr/local/libexec/broil-k3s` executable and the root-owned
  action profile, which [`k3s provision`](#install-the-host-prerequisites)
  installs with Broil's nerdctl and BuildKit.
  Create verifies them and never installs or replaces them. The target
  declares nothing about the K3s files: provision downloads the three pinned
  files into each member's [host cache](k3s-bootstrap.md#the-host-cache),
  and create copies from there. A host that cannot reach GitHub gets
  [the offline fill](k3s-bootstrap.md#fill-the-cache-offline).
- **Unclaimed, prepared hosts.** Meet every
  [host prerequisite](k3s-bootstrap.md#host-prerequisites), including canonical
  SSH access, explicit trust and privilege, cgroup/kernel setup, no active
  swap, sufficient capacity, correct clock, routes and free ports. Hosts must
  have no existing K3s data, configuration or service. `k3s provision` applies
  the kernel module, forwarding, swap and NTP settings; packages, the account
  and its key come from your base provisioning or `broil remote provision`.
- **The tools Broil runs.** Every member needs the Ubuntu tools of
  [Tools Broil runs on hosts](k3s-bootstrap.md#tools-broil-runs-on-hosts). A
  stock Ubuntu 24.04 cloud image lacks `ipset`, so list that package in the
  machine's `remote provision` profile. No Python is needed on hosts.
- **A non-PTY privilege route.** Broil drives each member over SSH with fixed
  commands of standard tools, run as root through the target's `privilege`
  profile. It copies no program to the host and installs nothing of its own
  there besides the pinned files below. Nothing is pasted into
  `remote.scripts`.
- **Names and network.** Set the members' actual addresses/interfaces, API and
  registration endpoints, certificate names and non-overlapping pod/service
  CIDRs. K3s's packaged Traefik and ServiceLB bind TCP ports 80 and 443 on
  every untainted member; see
  [Use K3s's packaged add-ons](k3s-manage.md#use-k3ss-packaged-add-ons).
- **Protected values.** Put the server and agent tokens in the configured
  [secret store](secrets.md). A reference such as
  `{set: example/lab, key: server-token}` identifies a store-relative set and
  literal key, not the value. Each token is 64 lowercase hexadecimal
  characters, such as `openssl rand -hex 32` prints, and the two differ.
  `create` refuses any other value with failure `credential`.

### Move a target to this Broil

A target that an earlier Broil created holds an earlier action profile. This
Broil pins another profile, because the trim removed control bodies and
configuration keys, and this release drops the pins of the Python host
programs and adds `layout` (see
[Installed executable and action profile](k3s-bootstrap.md#installed-executable-and-action-profile)).
So an existing target needs one recreate. First remove the
keys that config loading now refuses, `bootstrap` included (see
[Removed keys](k3s.md#removed-keys)). The project's old manifest file and
bundle directory are no longer read and can be deleted. Provision then names
the recreate:

```text
broil: k3s provision: ownership: claimed (vm holds the claim of target local under action profile sha256:34c2bf3c9e1b1e98a29029315a03c362049ddd0c463de87076d2e7dbbbe82cc7, and this Broil pins sha256:649ee28287339f5341ba2a3c85cec2f4ee2e5a5e6939f01235710594d1eddef3, so run k3s plan local --action recreate --observe)
```

```sh
broil env dev broil k3s plan local --action recreate --observe
broil env dev broil k3s create local --recreate --approve "$approval"
```

Set `approval` to the plan's `approval` digest. The declaration counts as
changed, because the removed keys are gone. The recreate reads no operation
record of the old store, only the owner record and the operation names, so it
replaces a target that any earlier Broil created, and its removal also clears
what the earlier Broil installed on the hosts for its own add-ons and
registry. Its removal deletes every entry of `/var/lib/broil/k3s` except the
action profile, so the earlier Broil's attempt records, generations and
`activation.json` go with it, and the disk the generations held is freed. An
earlier Broil kept no host cache, so the recreate's provision
stage downloads the three files into it; a host that cannot reach GitHub gets
[the offline fill](k3s-bootstrap.md#fill-the-cache-offline) before the
recreate. See [Recreate the target](#recreate-the-target).

## Install the host prerequisites

`k3s provision` installs on the machine of every member what create verifies
and never installs, and the nerdctl and BuildKit that
[containerd builds](images.md) and `broil nerdctl` use. It runs on each
member, in declaration order and one at a time, over the canonical route with
the target's `privilege`. Per member, in this order, it:

1. inspects the host profile, the privilege route, the installed executable
   and profile, the machine claim and any K3s installation, and classifies
   the host `absent`, `owned` (this target's claim), `claimed` (another Broil
   target's claim), `foreign` (a K3s without a Broil claim) or `residue`
   (Broil host records without a claim); after the host profile and before
   the privilege route it checks that the host has every
   [tool Broil runs](k3s-bootstrap.md#tools-broil-runs-on-hosts); it also
   inspects the [host cache](k3s-bootstrap.md#the-host-cache), its directories
   and each entry's type, owner, mode and size, and the free space on its
   filesystem;
2. `modules`: writes `/etc/modules-load.d/broil-k3s.conf` naming `overlay` and
   `br_netfilter`, and loads both;
3. `sysctl`: writes `/etc/sysctl.d/90-broil-k3s.conf` with
   `net.ipv4.ip_forward = 1`, and applies it;
4. `swap`: turns active swap off and masks its systemd swap units, so it
   stays off after a reboot;
5. `ntp`: enables the host's NTP client with `timedatectl set-ntp true`;
   preparation's `clock` check observes synchronization later, at create;
6. `cache`: makes sure the host cache holds the three pinned files, `k3s`,
   `k3s-airgap-images-amd64.tar.gz` and
   `nerdctl-full-2.4.4-linux-amd64.tar.gz`, under
   `/var/cache/broil/k3s/v1.36.4+k3s1/`. An entry that is there is read in
   full and its SHA-256 checked against the pin; one that is missing is
   downloaded on the host from its pinned GitHub origin under the
   [download rules](k3s-bootstrap.md#downloads). It is `unchanged` when every
   entry was there, and `done` when it downloaded one;
7. `executable`: copies the pinned K3s executable from the host cache,
   checking its size and SHA-256 against the bootstrap index while copying,
   and publishes it atomically at `/usr/local/libexec/broil-k3s`, root-owned,
   mode 0755;
8. `profile`: publishes the shipped action profile at
   `/var/lib/broil/k3s/action-profile.json`, root-owned, mode 0600, in a
   root-owned directory of mode 0700;
9. `nerdctl`: checks the pinned nerdctl-full 2.4.4 archive in the host
   cache the same way, and extracts nerdctl, buildctl, buildkitd and the CNI
   plugins, 23 files, into the **nerdctl prefix**
   `/usr/local/libexec/broil-nerdctl/`, root-owned, with an empty
   `buildkitd.toml` and `nerdctl.toml`. Nothing goes to `/usr/local/bin`;
10. `buildkit`: installs Broil's BuildKit unit,
   `/etc/systemd/system/broil-buildkit.service`, wanted by `broil-k3s.service`
   and `broil-k3s-agent.service`, and restarts it when K3s is running. It
   starts after K3s and stops with it. Its BuildKit writes into K3s's
   containerd in namespace `k8s.io`, listens on
   `/run/broil-buildkit/buildkitd.sock` and runs `RUN` steps on the host's
   network. Its empty configuration keeps any `/etc/buildkit/buildkitd.toml`
   from applying.

```sh
broil env dev broil k3s provision local
```

An effect that already matches reports `unchanged` and writes nothing, so a
repeat reports every effect `unchanged`, downloads nothing and copies nothing.
The executable and nerdctl are copies, never links, so deleting the cache
later leaves them intact. A failed member
does not stop the next one. Provision never installs packages, creates
accounts, changes SSH, firewall, Docker, containerd or K3s configuration,
writes to `/usr/local/bin`, starts K3s or writes a Broil record. On an `owned`
or `claimed` host it never changes the executable or the profile, because
changing them under an installation strands its records: when either differs
from this Broil's pins it refuses `ownership: claimed` and names a recreate,
and one that is missing there is installed as on any host. The nerdctl pin is
part of the profile, so a target that an earlier Broil created needs one
[recreate](#recreate-the-target) before provision installs nerdctl and
BuildKit there. Under the same profile, the `nerdctl` and `buildkit` effects
install what is missing and restore what differs. A foreign K3s is left in
place and reported, with recovery `recreate`, because create's foreign
installation check will refuse that host.

Provision resolves none of the target's protected references and writes
nothing under `state/`, so it can run while a machine image is built. It needs
only the machine's enrolled host key, canonical access with a key that needs no
secret (a key file without a passphrase, or an agent key), a privilege route
that needs no secret-store value (passwordless sudo, or a sudo password from a
prompt, file or helper provider), and, for each file missing from the host
cache, direct HTTPS access from the host to `github.com` and the hosts its
release downloads redirect to. The host uses no proxy: a host that reaches
GitHub only through one gets [the offline fill](k3s-bootstrap.md#fill-the-cache-offline).
A host whose cache already holds the three files needs no network access
beyond its SSH route, and the controller sends it no file. Provision opens
the secret store only when the machine's own authentication or privilege
profile names a store provider.

Provision copies no program to the host and needs no Python there. Each
command it runs is fixed text of standard Ubuntu tools; a download is the
host's `curl`, and the nerdctl extraction its `tar` and `gzip`.

Its refusals print one line and change nothing, for example:

```text
broil: k3s provision: ownership: claimed (vm holds the claim of target local under action profile sha256:34c2bf3c9e1b1e98a29029315a03c362049ddd0c463de87076d2e7dbbbe82cc7, and this Broil pins sha256:649ee28287339f5341ba2a3c85cec2f4ee2e5a5e6939f01235710594d1eddef3, so run k3s plan local --action recreate --observe)
broil: k3s provision: readiness: host-profile (vm runs ubuntu 22.04 on amd64, and K3s members need Ubuntu 24.04 on amd64 with systemd)
broil: k3s provision: readiness: tools (vm lacks /usr/sbin/ipset from package ipset, so add ipset to the packages of a remote provision profile of vm, run remote provision -m vm, then run k3s provision local again)
broil: k3s provision: readiness: privilege (sudo on vm asked for a password, so give privilege profile root a password secret or allow account broil passwordless sudo)
broil: k3s provision: integrity: cache (/var/cache/broil/k3s/v1.36.4+k3s1 on vm must be a directory owned by root that group and other cannot write, so make it a root-owned directory with mode 0755, then run k3s provision local again)
broil: k3s provision: integrity: cache (/var/cache/broil/k3s/v1.36.4+k3s1/k3s on vm must be a regular file owned by root with one link, mode 0644 or 0600 and 78991522 bytes, so delete it and run k3s provision local again)
broil: k3s provision: integrity: cache (/var/cache/broil/k3s/.lock on vm must be a regular file owned by root with one link and mode 0600, so delete it and run k3s provision local again)
broil: k3s provision: readiness: capacity (vm has 412 MB free for /var/cache/broil/k3s, and its 3 missing assets need 595 MB with 1 GiB left free, so free space there, then run k3s provision local again)
broil: k3s provision: busy: lock (the target lock of local is held by another broil process, so let it finish, then run k3s provision local again)
broil: k3s provision: busy: writer (the host lock of vm is held by a running broil process, so let it finish or stop it, then run k3s provision local again)
```

Provision checks every member before any effect on any member: the
`integrity: cache` lines name the first cache directory, then the lock file,
then the first entry that breaks a rule of
[the host cache](k3s-bootstrap.md#the-host-cache), and `readiness: capacity`
names the member's own count and sizes (MB are 1000000 bytes; one missing
asset reads `its 1 missing asset needs`). `readiness: tools` names every
missing tool with its package, in the order of the tool table, and each
package once. `busy: writer` means another Broil process held a host's lock
for more than 30 seconds; the lock names no operation. Provision also refuses
`configuration: origin` from an environment that shares the target.

Each member's row has one `assets` row per file, `k3s`, `k3s-airgap` and
`nerdctl` in that order, with its `origin`, its cache `path`, its `source`
(`cache` when the entry was there and matched, `download` when this run
fetched it or was fetching it when it failed, null when not reached), its
`outcome` and, for a failed row, a `reason`. A failed `cache` effect stops
the member's later effects, which report `not-run`, and the report names
what ended it:

| Detail | Failure | What happened | Next step |
| --- | --- | --- | --- |
| `download` | `transport` | A connection, a certificate, a status, a redirect that breaks a download rule, or 30 seconds without data ended a download | Rerun once the host reaches GitHub, or fill the cache offline and rerun |
| `download` | `timeout` | The `cache` effect reached its deadline: the target's `step_timeout`, or the operation timeout when that came first. The files it finished stay in the cache | Rerun, which downloads only what is missing, raise that limit, or fill the cache offline |
| `asset` | `integrity` | A download or a cache entry differs from the pin in size or SHA-256; a copy in the `executable` or `nerdctl` effect that differs fails that effect the same way, and nothing is installed | Delete a wrong cache entry first, as its reason says, then rerun |
| none | `storage` | The cache's filesystem refuses a rename that never replaces a name | Give `/var/cache/broil` a local filesystem that supports it, then rerun |

The failed row's `reason` is one sentence that starts with the origin, or with
the cache path for an entry already on the host, for example:

```text
https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s-airgap-images-amd64.tar.gz: connecting to github.com failed
https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s-airgap-images-amd64.tar.gz: the certificate of release-assets.githubusercontent.com does not verify
https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s-airgap-images-amd64.tar.gz: release-assets.githubusercontent.com answered HTTP 404
https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s-airgap-images-amd64.tar.gz: redirect 2 leads to a URL that is not https or carries a user name or password
https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s-airgap-images-amd64.tar.gz: the redirect from github.com named no https location
https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s-airgap-images-amd64.tar.gz: it redirects more than 5 times
https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s-airgap-images-amd64.tar.gz: release-assets.githubusercontent.com sent nothing for 30 seconds
https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s-airgap-images-amd64.tar.gz: the cache effect reached step_timeout (15m) after 141557760 of 193296259 bytes, so raise step_timeout or fill the cache offline
https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s-airgap-images-amd64.tar.gz: the cache effect reached operation_timeout (2h) after 141557760 of 193296259 bytes, so raise operation_timeout or fill the cache offline
https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s-airgap-images-amd64.tar.gz: release-assets.githubusercontent.com announced 200000000 bytes, and the pin is 193296259
https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s-airgap-images-amd64.tar.gz: the download passed the pinned 193296259 bytes
https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s-airgap-images-amd64.tar.gz: the download ended after 120586240 of 193296259 bytes
https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s-airgap-images-amd64.tar.gz: the download has SHA-256 4f1c2b0e9a7d3365e8b2c4f0a1d9e7b3c6a5f2e8d0b1c3a4e7f9d2b6c8a0e1f3, and the pin is a5a6c970a992ce6ed5801b5fd090aa7edde354a786eb0e7d75b162d0b22901dd
/var/cache/broil/k3s/v1.36.4+k3s1/k3s-airgap-images-amd64.tar.gz: the entry has SHA-256 4f1c2b0e9a7d3365e8b2c4f0a1d9e7b3c6a5f2e8d0b1c3a4e7f9d2b6c8a0e1f3, and the pin is a5a6c970a992ce6ed5801b5fd090aa7edde354a786eb0e7d75b162d0b22901dd, so delete it and run k3s provision local again
/var/cache/broil/k3s/v1.36.4+k3s1/k3s-airgap-images-amd64.tar.gz: the entry must be a regular file owned by root with one link, mode 0644 or 0600 and 193296259 bytes, so delete it and run k3s provision local again
```

The last line is an entry that changed between the checks before any effect
and the effect that read it. A wait cut short because the deadline came before
30 seconds passed takes a timeout reason, and a wait for the cache's lock that
reaches the deadline fails the first missing file's row with 0 bytes.
Provision never retries on its own. A lost connection, a deadline or a second
interrupt reports the member, and the effect or asset row in progress,
`interrupted`; provision observes again on the next run and repeats only what
does not match.

### Build a VM image and start a session

A development VM is one declared machine, here `vm` at 127.0.0.1, whose
controller is the VM itself. Nothing in Broil is specific to VMs: the image
build and the session use the same generic commands as any host. These examples
use the [shared declaration](k3s.md#share-a-machine-and-a-target-between-environments)
with environments `dev` and `ci`, target `local` and project root `/srv/shop`.
The [reference example](examples/reference/README.md) runs this sequence in a
complete project.

The image build has no secret values, so it runs only leaves that need none:
it enrolls the VM's host key, runs the project's base provisioning (packages,
the account `broil` with its key, passwordless sudo) and installs Broil's
pinned K3s prerequisites. The project supplies no K3s files: provision
downloads the three pinned files from their GitHub releases into the VM's host
cache, then installs from there:

```sh
broil env dev broil remote trust -m vm --fingerprint SHA256:Vb1q3x0J8mH2fYk5Qe9sTzL4uWcR7pNdA6gBoXiE0Ms
broil env dev broil remote provision -m vm
broil env dev broil k3s provision local
```

Replace the fingerprint with your VM's host key. The provision report:

```text
detail	null
failure	null
format_version	1
k3s	{"path":"/usr/local/libexec/broil-k3s","sha256":"835873f37245fc615f547a2fe2af9402a347875f13fa64a1f136de644955ea3f","version":"v1.36.4+k3s1"}
members	[{"assets":[{"id":"k3s","origin":"https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s","outcome":"done","path":"/var/cache/broil/k3s/v1.36.4+k3s1/k3s","reason":null,"source":"download"},{"id":"k3s-airgap","origin":"https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s-airgap-images-amd64.tar.gz","outcome":"done","path":"/var/cache/broil/k3s/v1.36.4+k3s1/k3s-airgap-images-amd64.tar.gz","reason":null,"source":"download"},{"id":"nerdctl","origin":"https://github.com/containerd/nerdctl/releases/download/v2.4.4/nerdctl-full-2.4.4-linux-amd64.tar.gz","outcome":"done","path":"/var/cache/broil/k3s/v1.36.4+k3s1/nerdctl-full-2.4.4-linux-amd64.tar.gz","reason":null,"source":"download"}],"effects":[{"effect":"modules","outcome":"done"},{"effect":"sysctl","outcome":"done"},{"effect":"swap","outcome":"done"},{"effect":"ntp","outcome":"unchanged"},{"effect":"cache","outcome":"done"},{"effect":"executable","outcome":"done"},{"effect":"profile","outcome":"done"},{"effect":"nerdctl","outcome":"done"},{"effect":"buildkit","outcome":"done"}],"host":{"architecture":"amd64","init":"systemd","os":"ubuntu","release":"24.04"},"installation":"absent","machine":"vm","member":"vm-1","outcome":"succeeded"}]
outcome	"succeeded"
profile	{"path":"/var/lib/broil/k3s/action-profile.json","sha256":"649ee28287339f5341ba2a3c85cec2f4ee2e5a5e6939f01235710594d1eddef3"}
recovery	{"choice":"none","operation":null,"subject":null}
scope	{"environment":"dev","hash":"608d268d97fa3f4aca06741d78e6239fe06b4f46c2ae3937171a1ec4296bc7f4","project":"/srv/shop","target":"local"}
truncated	false
view	"provision"
```

A second run reports every effect `unchanged` and each `assets` row
`unchanged` with `source` `cache`. The image now holds the pinned executable,
the action profile, the kernel settings, Broil's nerdctl and its BuildKit
unit, the host cache with all three files, and no Broil claim or record, so
every VM made from it starts unowned, and creates its cluster without reaching
GitHub, because create copies its files from that cache. The report has no
`completion_unknown` field. A session on a VM made from that
image, with the secret store available, creates the cluster, exports administrator access for the deploy
scripts into a directory of its own with mode 0700, and deploys:

```sh
broil env dev broil k3s create local
install -d -m 0700 local/k3s
broil env dev broil k3s access export local --output local/k3s/local.yaml
broil env dev broil run deploy
broil env ci broil run deploy
```

`create` reads the server and agent tokens from the secret store, starts K3s
and waits until K3s's packaged add-ons are ready. Broil's
BuildKit starts with K3s, so the session can then build the project's images
with [`broil image build`](images.md). Keep
`local/` out of version control; see
[Export administrator access deliberately](k3s-manage.md#export-administrator-access-deliberately)
before you export. One exported file serves both environments, because they
share one cluster. A later session on a VM restored with the same address runs
the same `create`, which observes the owned cluster and changes nothing, and
keeps using the exported file. When the VM comes back with another address,
when its image carried a K3s of its own, or when it was made again from the
image while the checkout kept the old target's records, replace the cluster
with a [recreate](#recreate-the-target).

## Preview the selected work

K3s commands need a known active environment, which `broil env <environment>`
selects, including when using `--file`. The target name is resolved only in
that project's selected environment. A shell's `BROIL_ROOT` cannot redirect
the selected project.

From the configured project root:

```sh
broil env lab broil k3s show demo --format json
broil env lab broil k3s plan demo --action create --format json
```

The first result shows the declaration. The plan lists the intended members,
resources, unopened file paths and protected references. Neither command
acquires the referenced values, contacts hosts or creates operation state.
Generated identities and readiness are still unknown. Successful parsing is
not proof that hosts, assets or credentials are ready.

To select a file while working in another directory, replace the absolute
example path below with your project's file. Put `--file` before `k3s`:

```sh
broil env lab broil --file /srv/project/broil.yaml k3s plan demo --action create --format json
```

An optional observation adds recorded facts and current member ownership and
identity reads. It does not create an operation or inspect live component
readiness; unavailable observations retain their failure and exit 1:

```sh
broil env lab broil k3s plan demo --action create --observe --format json
```

## Create and read the result

Creation modifies every selected member. Its stages run in this order:
`hosts` (host checks, the `tools` check among them, then `k3s-airgap` copied
from each member's host cache straight into K3s's images directory
`/var/lib/rancher/k3s/agent/images/`, once; it downloads nothing), `first-server`, `servers` (servers 2 and 3, on a
three-server target), `agents` (in waves of `agent_wave_size`, when agents are
declared) and `network`, which waits until every member's networking has
settled and K3s's packaged CoreDNS, local-path-provisioner, Traefik and
ServiceLB are ready, for at most 15 minutes. Review the preview first, then
run:

```sh
broil env lab broil k3s create demo --non-interactive --format json
```

Read `outcome`, each stage's calls and readiness, and `operations`. The
`network` stage row of a successful create reports `readiness`
`{"services":"ready","storage":"ready"}` and the time it waited in
`waited_ms`. Exit 0 means every stage reached its own completion requirement.
It does not establish application health. The
[stage reference](k3s-operations.md#create-and-its-stages) explains each
stage. An operation ID identifies recorded work; it is not a credential or
permission to replay a write. Reports are bounded to one complete 4 MiB payload.

An unchanged repeat observes existing identities and does only what is
missing: preparation finds its files in place and copies nothing, the first
server and the joins observe their owned members, and `network` observes the
add-ons again. A repeat after an interrupted create finishes the interrupted
work the same way. It never resets, removes or
recreates an installation, and it does not erase failed records or adopt
foreign resources. A repeated `create` is the way to check an owned cluster
again. Once the cluster is published, use the
[management guide](k3s-manage.md) for access, deployment and reset. To join a
declared member individually, use the [server](k3s-server-join.md) or
[agent](k3s-agent-join.md) procedure.

### K3s's unit and its guard

`create` writes K3s's unit with a guard before every start. The unit's
`ExecStartPre=/usr/bin/sha256sum --check --status
/var/lib/broil/k3s/owners/<owner>/service/guard.sha256` checks a list that
Broil writes beside the owner records, root-owned with mode 0600, in
`sha256sum`'s own format, naming in this order the executable
`/usr/local/libexec/broil-k3s`, `/etc/rancher/k3s/config.yaml` and the unit
`/etc/systemd/system/broil-k3s.service` (`broil-k3s-agent.service` on an
agent). So systemd starts K3s only while those are the files that Broil
installed. When a listed file differs or is missing, `sha256sum` exits 1 and
systemd does not start K3s. After five refused starts within 300 seconds
systemd stops trying and the unit stays failed. To see which file differs,
run the same check on the host without `--status`:

```text
vm $ sudo sha256sum --check /var/lib/broil/k3s/owners/920a8f6e6e05698768df9b039d2a7082/service/guard.sha256
/usr/local/libexec/broil-k3s: OK
/etc/rancher/k3s/config.yaml: FAILED
/etc/systemd/system/broil-k3s.service: OK
sha256sum: WARNING: 1 computed checksum did NOT match
```

The guard compares the files' bytes. It does not check their owners and
modes or the token files.

## If creation stops

Keep the report and its operation IDs. The first SIGINT or SIGTERM prints
`broil: k3s create: stopping after the work in progress. Interrupt again to cancel it`
and stops scheduling after the current call settles; a second cancels it under
its existing clock, and the operation it stopped reads `interrupted`.
Cancellation is not rollback, and a call already running can outlive the
command's scheduling timeout.

An `interrupted` create, after a lost connection, a deadline or a second
interrupt, is finished by running `create` again: each step checks the hosts
first and does only what is missing. See
[An interrupted create](#an-interrupted-create).

A host that lacks a tool Broil runs fails the `hosts` stage's `tools` check
before any write on any host, with failure `readiness`, detail `tools` and
recovery `provision` naming the member; its observed `missing_tools` fact
names each missing tool's `path` and `package`. Run `k3s provision <target>`,
which refuses `readiness: tools` with the packages to add, then `create`
again. A host whose cache lacks `k3s` or `k3s-airgap`, or holds an entry that breaks
a cache rule or has the wrong size, fails the `hosts` stage's
`bootstrap-cache` check before any write on any host, with failure
`readiness`, detail `bootstrap-cache` and recovery `provision` naming the
member; the member's observed `cache` fact names each file's path and status
(see [Host prerequisites](k3s-bootstrap.md#host-prerequisites)). An entry of
the pinned size with other bytes fails the copy instead, with detail `asset`,
failure `integrity` and the same recovery. Run `k3s provision <target>`, then
`k3s create <target>` again. A host that holds a K3s of its own fails the
`hosts` stage on preparation's foreign-installation check, with recovery
`recreate`. A declaration changed
since creation refuses before any effect and names the plan, for example
`broil: k3s create: configuration: declaration (members[0].node_ip of target local changed since creation, so run k3s plan local --action recreate --observe)`.
Both continue with a [recreate](#recreate-the-target), as does a create that
was interrupted and that running again cannot finish.

A `network` stage whose add-ons stay below ready at its bound fails with
failure `readiness` and recovery `rerun`; `kubectl -n kube-system get pods`
shows which add-on did not finish. Rerun `create` once it runs.

Inspect [local operation records](k3s-operations.md#read-local-records), then
follow the returned `recovery.choice`; for `rerun`, `operation show` names the
command in `recovery.command`. `operator-recovery` is a boundary, not an
available force-clear command. Do not delete locks or records to force a
rerun.

## Recreate the target

Plain `create` never removes anything. `create --recreate` removes every K3s
on the target's machines, Broil's or a foreign one, deletes Broil's records on
those hosts and the controller's records of the target, provisions the hosts
again and creates the cluster afresh, all under one approval. Use it when a
machine came back with another address, when a machine image left a K3s of its
own, when a create was interrupted and running it again cannot finish, to
adopt a changed declaration, or to replace a target that an earlier Broil
created. Run it from the target's origin environment.

It takes two steps: an observed plan, then the recreate with the plan's
`approval` digest. The plan reads the hosts and records and changes nothing.
In this example the VM was restored from a snapshot with address 10.10.20.9
on `eth0`, and the operator changed `node_ip`, the `tls_sans` entry and
`registration_endpoint` in `dev`'s declaration. `node_ip` is fixed at
creation, so plain create refuses and names the plan:

```sh
broil env dev broil k3s create local
broil env dev broil k3s plan local --action recreate --observe
```

```text
broil: k3s create: configuration: declaration (members[0].node_ip of target local changed since creation, so run k3s plan local --action recreate --observe)
action	"recreate"
approval	"sha256:542a2259d1ade99be89937cd28a52c9bc459752856aa63bf37beb654cf6a6362"
effects	[{"action":"stop-services","image":null,"member":"vm-1","release":null},{"action":"remove-k3s","image":null,"member":"vm-1","release":null},{"action":"delete-host-records","image":null,"member":"vm-1","release":null},{"action":"delete-records","image":null,"member":null,"release":null},{"action":"provision","image":null,"member":"vm-1","release":null},{"action":"create","image":null,"member":null,"release":null}]
recreate	{"declaration":{"changed":true,"recorded_sha256":"01d0dd24b1ce885d3d81749bd4447d04647cbb921da42cd55321e34772d5f114","sha256":"1caa8adcdd17140ebfafbaf72ff52c9573284307f2b9c3ec345760b9fa1481e1"},"delete":{"operations":4,"owner":"d56cd93711870fc994a71b3498cc0b64","releases":[]},"hosts":[{"claim":{"environment":"dev","owner":"d56cd93711870fc994a71b3498cc0b64","project":"/srv/shop","target":"local"},"installation":"owned","machine":"vm","member":"vm-1","paths":["/etc/rancher/k3s","/etc/systemd/system/broil-k3s.service","/var/lib/broil/k3s/machine-claim.json","/var/lib/broil/k3s/owners","/var/lib/kubelet","/var/lib/rancher/k3s"],"profile_sha256":"649ee28287339f5341ba2a3c85cec2f4ee2e5a5e6939f01235710594d1eddef3","reachable":true,"replicas":[],"units":["broil-k3s.service"]}]}
refusals	[]
```

The plan's other fields, those of the create that follows, are elided, and
its `paths` show a selection: a plan lists every present path of the removal
set, so an owned host also lists entries such as `/run/k3s` and the host lock
`/var/lib/broil/k3s/mutation.lock`, and a host that an earlier Broil prepared
also its `/var/lib/broil/k3s/attempts` and `activation.json`.
`recreate.hosts` has one row per declared member with its installation class,
claim, units and paths. `recreate.delete` names every controller record that
the recreate deletes: the old owner and the count of its operations.
`replicas` and `delete.releases` name the registry replicas and release
stores that an earlier Broil left, and are empty for a target that this Broil
created. Review them, then approve that exact plan and export access again:

```sh
broil env dev broil k3s create local --recreate --approve sha256:542a2259d1ade99be89937cd28a52c9bc459752856aa63bf37beb654cf6a6362
rm local/k3s/local.yaml
broil env dev broil k3s access export local --output local/k3s/local.yaml
```

```text
operations	[{"action":"prepare-hosts","created_ms":1797840780000,"failure":null,"operation":"infra-operation-2dc789887f09ac14cf77fb3e9eb53a7e","outcome":"succeeded"}, …]
outcome	"succeeded"
recreate	{"deleted":{"operations":4,"owner":"d56cd93711870fc994a71b3498cc0b64","releases":[]},"provisioned":[{"member":"vm-1","outcome":"succeeded"}],"removed":[{"installation":"owned","member":"vm-1","outcome":"succeeded"}]}
stages	[{ …,"stage":"remove", …},{ …,"stage":"provision", …},{ …,"stage":"hosts", …}, …]
stopped	null
view	"create"
```

Exit status 0. Once the removal succeeded, the recreate deleted the old
owner's records, its 4 operations: the earlier create's 3 and a reset. The removal itself is never recorded as
an operation: only this report names it, in `recreate.removed` and the
`remove` stage, and `operations` lists only the create's operations, shortened
here. `show` names the deleted owner and counts under `recreated`; plain
create reports `recreate` null. The new cluster has a new owner, CA and
cluster UID, so the old kubeconfig no longer works and is exported again, and
the node starts with no images and an empty build cache. Build the images
again, then deploy every environment again.

`--recreate` and `--approve` go together: `create --recreate` without
`--approve` fails `broil: missing required k3s option --approve`, and
`create --approve` without `--recreate` fails
`broil: unexpected option --approve for k3s create without --recreate`. A plan
without `--observe` reports intended effects from the declaration alone and no
approval. A script runs the two steps with the plan's JSON:

```sh
approval=$(broil env dev broil k3s plan local --action recreate --observe --format json | jq -r .approval)
broil env dev broil k3s create local --recreate --approve "$approval"
```

### What a recreate does

Under the target lock, in this order, the recreate:

1. Revalidates the approved facts under the target lock and each host's lock.
   A changed fact refuses `stale-approval`, and a host whose lock a running
   Broil process holds refuses `busy: writer`. The provision stage's own
   checks run here too, before the removal: a host that lacks a tool Broil
   runs refuses `readiness: tools`, a host cache that breaks a cache rule
   refuses `integrity: cache`, and too little room for its missing files
   refuses `readiness: capacity`, with the lines that `k3s provision` prints.
2. Removes, unrecorded, agents in reverse declaration order, then servers in
   reverse order, the first server last, over the routes of the current
   declaration. On each host it stops `broil-buildkit.service` without
   disabling it, then stops and disables the K3s units, Broil's or
   a foreign `k3s.service` or `k3s-agent.service`; ends the K3s processes and
   their container shims; unmounts the K3s and kubelet mounts below the
   directories it deletes, never one of those directories and nothing at or
   below `/var/lib/rancher/k3s/storage`; deletes the K3s network interfaces
   (`cni0`, `flannel.1`) and nerdctl's bridge `nerdctl0`, the K3s iptables chains, the `KUBE-` ipsets of K3s's
   network-policy controller and the `kube-proxy` nftables tables; and deletes
   the plan's paths: `/etc/rancher/k3s`, `/var/lib/rancher/k3s` except its
   `storage` directory, `/var/lib/kubelet`, `/run/k3s`, `/run/flannel`,
   `/var/lib/cni/networks/cbr0` and `/var/lib/cni/flannel`, the **build
   state** (BuildKit's cache in `/var/lib/broil-buildkit`, its socket
   directory `/run/broil-buildkit`, nerdctl's data root and network
   configuration in `/var/lib/broil-nerdctl`, and the address allocations of
   nerdctl's default network in `/var/lib/cni/networks/bridge`) and nothing
   else under `/var/lib/cni`, interrupted nerdctl temporaries in
   `/usr/local/libexec`, the K3s units, a foreign `/usr/local/bin/k3s` with
   the `kubectl`, `crictl` and `ctr` links that point at it, the
   `k3s-killall.sh`, `k3s-uninstall.sh` and `k3s-agent-uninstall.sh` scripts,
   any registry replica that an earlier Broil left on the host, and
   Broil's host records: every entry of `/var/lib/broil/k3s` except the
   action profile, an earlier Broil's attempts, generations and
   `activation.json` included.
3. Deletes the old records on the controller, only once every host's removal
   succeeded: the old owner's store with every operation, the interrupted ones
   included, and every release store that an earlier Broil left for the
   target, those of environments that no longer share it included. A deletion
   marker that replaces the owner record makes a stopped deletion visible and
   finishable. No copy is kept.
4. Provisions every member, as `k3s provision` does, downloading only the
   files its host cache lacks. The removal leaves the host cache in place, so
   a recreate of a provisioned target downloads nothing.
5. Creates the target as a first create, with a fresh owner, whose record
   keeps `recreated`: the approval, the deleted owner and the counts of what
   was deleted.

It never runs an image's `k3s-uninstall.sh` or `k3s-killall.sh`, and it
removes the files that the plan lists and nothing found by name alone. It
reads no operation record of the old store, only the owner record when this
Broil can read it and the names of the operations, so it also replaces a
target that an earlier Broil or profile created.

| Kept | Deleted |
| --- | --- |
| `/usr/local/libexec/broil-k3s` and the action profile when they match the pins | The datastore with every Kubernetes object and Secret |
| The nerdctl prefix `/usr/local/libexec/broil-nerdctl` and `broil-buildkit.service` with its two wants links | The nodes' images and image pins, the built ones included |
| The host cache under `/var/cache/broil/k3s` | |
| Docker, other containerd and BuildKit services with their data | The build state: Broil's BuildKit cache and nerdctl's containers, volumes and networks |
| hostPath directories outside the paths above | Registry replicas that an earlier Broil left |
| The local-path volumes under `/var/lib/rancher/k3s/storage`, which the new cluster does not adopt | Broil's host records |
| Every other file, the host's packages, accounts, SSH and firewall configuration | On the controller, the old owner's operations |
| On the controller, the secret store, trust store and exported kubeconfig files, which stop working | Release stores that an earlier Broil left for the target |

A host that holds only build state, and no K3s or Broil host record, counts
as `absent`, so the recreate leaves its build state in place. A
[reset](k3s-manage.md#reset-the-target-to-empty) keeps the build state, as it
keeps every host's data. Only a recreate deletes it.

Objects that deploy scripts applied are gone with the old cluster: build the
images again and deploy every environment again. Node labels that scripts set
are gone too; the new nodes start with their declared `members[].labels`.

### A K3s left by a machine image

Had the image been built on a base image with a stock K3s, `k3s provision`
would have installed Broil's prerequisites beside it and reported it in the
member's row, `"installation":"foreign"`. The session's create then fails its
`hosts` stage on preparation's foreign-installation check, and its recovery
names the recreate:

```sh
broil env dev broil k3s create local
broil env dev broil k3s plan local --action recreate --observe
broil env dev broil k3s create local --recreate --approve sha256:1a26611b00197047fe5f40b28e67aafb386f762c26cc1005d81881482a16ea70
```

```text
outcome	"failed"
recovery	{"choice":"recreate","operation":null,"subject":"vm-1"}
approval	"sha256:1a26611b00197047fe5f40b28e67aafb386f762c26cc1005d81881482a16ea70"
recreate	{"declaration":{"changed":false,"recorded_sha256":"01d0dd24b1ce885d3d81749bd4447d04647cbb921da42cd55321e34772d5f114","sha256":"01d0dd24b1ce885d3d81749bd4447d04647cbb921da42cd55321e34772d5f114"},"delete":{"operations":2,"owner":"b3691312e55a9c053b5467ef32842a2c","releases":[]},"hosts":[{"claim":null,"installation":"foreign","machine":"vm","member":"vm-1","paths":["/etc/rancher/k3s","/etc/systemd/system/k3s.service","/etc/systemd/system/k3s.service.env","/usr/local/bin/crictl","/usr/local/bin/ctr","/usr/local/bin/k3s","/usr/local/bin/k3s-killall.sh","/usr/local/bin/k3s-uninstall.sh","/usr/local/bin/kubectl","/var/lib/kubelet","/var/lib/rancher/k3s"],"profile_sha256":"649ee28287339f5341ba2a3c85cec2f4ee2e5a5e6939f01235710594d1eddef3","reachable":true,"replicas":[],"units":["k3s.service"]}]}
```

The first two lines are the failed create's, the rest the plan's; other
fields are elided. The failed create had already recorded an owner and its
two settled operations, which the recreate deletes. The three links `crictl`,
`ctr` and `kubectl` in `/usr/local/bin` are listed because they point at that
K3s executable; a link or file that does not is never listed.

### An interrupted create

Had the session's create lost its connection to the VM while K3s first
started, its report would name the interrupted operation in its recovery:

```sh
broil env dev broil k3s create local
```

```text
failure	"transport"
operations	[{"action":"prepare-hosts","created_ms":1797844800000,"failure":null,"operation":"infra-operation-15474a3de1948f4bb1f0817a9ecfe20f","outcome":"succeeded"},{"action":"create-server","created_ms":1797844806000,"failure":"transport","operation":"infra-operation-5c0e2a9d17b84f36a1e9d04c7b2f8a61","outcome":"interrupted"}]
outcome	"interrupted"
recovery	{"choice":"rerun","operation":"infra-operation-5c0e2a9d17b84f36a1e9d04c7b2f8a61","subject":"vm-1"}
stages	[{ …,"outcome":"succeeded", …,"stage":"hosts", …},{ …,"failure":"transport","outcome":"interrupted", …,"stage":"first-server","subject":"vm-1", …}]
```

Exit status 1. `operation show` gives the same next step from either
environment, as the command that finishes the operation:

```sh
broil env dev broil k3s operation show local infra-operation-5c0e2a9d17b84f36a1e9d04c7b2f8a61
broil env dev broil k3s create local
```

```text
action	"create-server"
outcome	"interrupted"
recovery	{"choice":"rerun","command":"k3s create local"}
view	"show"
outcome	"succeeded"
```

The first four lines are the show's, the last the rerun's; other fields are
elided. The rerun finishes the work, because each step checks the VM first
and does only what is missing: preparation finds its files in place, and the
first server finds the configuration and unit it wrote and starts K3s. The
rerun records operations of its own, and the interrupted one stays in the
history as `interrupted`. It blocks no later leaf. When a rerun cannot finish,
for example because the VM was rebuilt meanwhile, its report names a
recreate, and the recreate deletes the interrupted operation with the rest of
the records. While a Broil process still holds the host's lock, the
recreate's plan refuses `busy: writer` instead.

### Hosts the plan refuses

A recreate clears every declared member's host. A host whose claim names another Broil target (`claimed`), for
example one that an image carried from another checkout, is cleared too: its
row names that claim's project, environment and target, so the approval covers
it. The leaf and the plan refuse these with one line and no effect:

```text
broil: k3s plan: transport: unreachable (vm does not answer on its declared route, so restore the route and run k3s plan local --action recreate --observe)
broil: k3s plan: busy: writer (the host lock of vm is held by a running broil process, so let it finish or stop it, then plan again)
broil: k3s plan: bound: size (target local has 16390 operations, and one recreate plan names at most 16384)
```

These the plan reports in its `refusals` as `{detail, subject}` rows with a
null `approval`, and the leaf prints as a line. The `replica` refusal occurs
only on a host where an earlier Broil left registry storage:

```text
broil: k3s create: readiness: mount (/var/lib/kubelet on vm is a mount point, and recreate deletes no mount point, so unmount it and run k3s plan local --action recreate --observe)
broil: k3s create: ownership: replica (/srv/registry on vm holds no registry replica of target local, so move it away and run k3s plan local --action recreate --observe)
broil: k3s create: readiness: host-profile (vm runs ubuntu 22.04 on amd64, and K3s members need Ubuntu 24.04 on amd64 with systemd)
broil: k3s create: readiness: privilege (sudo on vm asked for a password, so give privilege profile root a password secret or allow account broil passwordless sudo)
```

A directory that the removal deletes whole and that is itself a mount point is
refused rather than unmounted, so a dedicated disk keeps its data. An earlier
Broil's registry storage path is deleted only when it has the registry storage
layout and its record names this target, or the host's claim. A host or record that changed after
the plan refuses
`broil: k3s create: ownership: stale-approval (the observed plan changed, so run k3s plan local --action recreate --observe)`;
plan again and approve the new digest.

### Where a recreate can stop

| Stopped | What remains | Next command |
| --- | --- | --- |
| During or after the removal, before the deletion marker | Every controller record, unchanged; hosts partly or fully cleared. Report detail `removal`, recovery `rerun` | Plan again, which observes cleared hosts as `absent` and partly cleared ones as `residue` and lists the same records; approve its digest, and the recreate repeats what is left of the removal and continues |
| While the old records are deleted | The deletion marker and the stores it still names; hosts cleared | Every leaf of the target except the reads and `plan --action recreate` refuses `busy: deletion (the records of owner d56cd93711870fc994a71b3498cc0b64 of target local are partly deleted, so run k3s plan local --action recreate --observe and recreate to finish)`; plan and recreate, which finishes the deletion before it provisions |
| After the deletion, before the create's first stage | No owner and no records of the target; hosts cleared, provisioned or not. Recovery `rerun` | Plain `create` creates the target as a first create; its preparation names any missing prerequisite, which `k3s provision` installs |
| During the create's stages | The new owner and its create operation | The create's own recovery, as for any create |

A failed provision stage reports the provision failure of its member, such
as detail `download` or `asset` with the failed `assets` row's reason, and
recovery `provision` with the member as subject: run `k3s provision local`,
then plain `k3s create local`, which creates the target as a first create.
Delete a wrong cache entry first, as its reason says. node_ip and the endpoints are fixed at creation, so every
address change of a machine needs a recreate; a stable address on the declared
interface avoids it. A recreate clears only declared members' hosts: take a
machine out of the declaration only together with a recreate, or its host
keeps its claim and K3s data.
