# Prepare K3s hosts and bootstrap assets

Host preparation checks that each declared member can run the pinned K3s
release, claims the member's machine for the target, and copies the airgap
images from the member's own host cache straight to where K3s reads them. This guide explains where those
files come from, what preparation needs from each host, what it observes, and
what it records. For declaration inspection, see
[inspect K3s target declarations](k3s.md); for reading operation records, see
[operation records and recovery](k3s-operations.md).

Preparation itself does not install or start K3s, import images, join nodes or
write credentials. Public `create` performs preparation first, then those
lifecycle steps. Run `k3s provision` and meet the host prerequisites below
before [creating the target](k3s-operations.md#create-and-its-stages).

Broil runs no program of its own on a host. It drives each member's machine
over SSH with fixed commands of standard Ubuntu tools that run as root through
the target's `privilege` route, and Broil on the controller decides every
step. A host needs no Python, and Broil copies nothing of its own to it; see
[Tools Broil runs on hosts](#tools-broil-runs-on-hosts).

## Why pinned assets

A cluster is only as trustworthy as the bytes it boots from. Broil therefore
never lets a project or a host decide what to install: the exact release
executable, the official air-gap image archive, whose images K3s's packaged
CoreDNS, local-path-provisioner, Traefik and ServiceLB run from, and the
nerdctl-full archive that `k3s provision` installs are pinned by origin, size
and SHA-256 in a **bootstrap index** that ships inside the Broil binary. A
target declares nothing about these files: it has no `bootstrap` table, and
the project keeps no manifest or bundle. A file with a different size or
digest is a refusal, never a new pin.

Each machine keeps the three files in its own **host cache**.
[`k3s provision`](k3s-create.md#install-the-host-prerequisites) is the one
command that downloads: it fills the cache from the pinned origins, on the host
itself, and checks every file's size and SHA-256 before it moves it into the
cache. Create's preparation downloads nothing and the controller sends no
file: preparation copies `k3s-airgap` from the member's cache straight into
K3s's images directory, checking the size and SHA-256 again while it copies.
The K3s executable is already in place, because provision installed it from
the same cache. There is no per-cluster copy: an images file that matches the
pin is left alone, a missing one is copied, and one with other bytes is never
replaced.

The official air-gap archive is checked by its pinned size and SHA-256 only.
Its image inventory was verified when the pin was made: its nested image
indexes name platforms and attestations that the archive does not contain, and
a source-carried policy enumerates exactly those absent entries for this one
archive. No host step decompresses or parses it.

## The bootstrap assets

The index pins three assets, each the unchanged file of its upstream release.
Provision installs `k3s` and `nerdctl` from the host cache, and preparation
copies `k3s-airgap` into K3s's images directory:

| Asset id | File name | Used by | Size | SHA-256 |
| --- | --- | --- | ---: | --- |
| `k3s` | `k3s` | provision, preparation | 78991522 | `835873f37245fc615f547a2fe2af9402a347875f13fa64a1f136de644955ea3f` |
| `k3s-airgap` | `k3s-airgap-images-amd64.tar.gz` | preparation | 193296259 | `a5a6c970a992ce6ed5801b5fd090aa7edde354a786eb0e7d75b162d0b22901dd` |
| `nerdctl` | `nerdctl-full-2.4.4-linux-amd64.tar.gz` | provision | 322500755 | `736d77feb4f615641dfcc0f4d2a3c6a7aa015012e392a0771f18d1e68cf63772` |

| Asset id | Origin |
| --- | --- |
| `k3s` | `https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s` |
| `k3s-airgap` | `https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s-airgap-images-amd64.tar.gz` |
| `nerdctl` | `https://github.com/containerd/nerdctl/releases/download/v2.4.4/nerdctl-full-2.4.4-linux-amd64.tar.gz` |

Together the three files hold 594788536 bytes, about 595 MB. The platform is
`linux/amd64` and the K3s version `v1.36.4+k3s1`, which a target's `version`
must equal. The `nerdctl` asset is the nerdctl-full 2.4.4 release archive,
with BuildKit 0.35.2; its SHA-256 is the value in the release's `SHA256SUMS`.
Preparation never uses it. Only `k3s provision`, and the provision stage of a
recreate, verify the cache entry's size and SHA-256 and extract its pinned
members in place, with the host's `tar` and `gzip`, into
`/usr/local/libexec/broil-nerdctl/`.

Earlier indexes also listed the cert-manager images and manifest and the
`coredns`, `traefik`, `distribution`, `auth`, `syncthing` and
`metrics-server` assets. None is an asset any more: K3s's own CoreDNS, Traefik
and ServiceLB run from the airgap archive, and its metrics-server stays
disabled.

## The host cache

Each machine keeps its own cache: one directory per K3s version, holding each
file under its upstream name:

```text
/var/cache/broil/k3s/v1.36.4+k3s1/k3s
/var/cache/broil/k3s/v1.36.4+k3s1/k3s-airgap-images-amd64.tar.gz
/var/cache/broil/k3s/v1.36.4+k3s1/nerdctl-full-2.4.4-linux-amd64.tar.gz
```

| Path | Rule |
| --- | --- |
| `/var/cache/broil`, `/var/cache/broil/k3s` and the version directory | A directory owned by root that group and other cannot write. Broil creates each with mode `0755`. No part of a cache path may be a symbolic link |
| Each entry | A regular file owned by root, with one link and mode `0644` or `0600`, of the pinned size and SHA-256. Broil writes entries with mode `0644` |
| `/var/cache/broil/k3s/.lock` | Broil's lock file, a regular file owned by root with one link and mode `0600`, held while provision writes the cache |
| `.partial-*` in the version directory | Provision's temporary files; the next provision deletes them under the lock |
| Any other name, an earlier version's directory included | Left alone and never read |

Provision checks these rules on every member before it changes anything, and
reads every present entry in full to check its SHA-256. Create checks the
rules and sizes in its `bootstrap-cache` check and the SHA-256 while it
copies. Broil never repairs, replaces, re-modes or deletes an entry: one that
breaks a rule or differs from its pin is refused with its path, and deleting
it lets the next provision download it again. An entry of another owner or
mode can mean the host was tampered with, so that decision stays with you.

No command deletes the cache. It is no Broil record and no part of a K3s
installation: it stays through `k3s reset` and `create --recreate`, and an
image build keeps it, so every machine made from a provisioned image creates
its cluster without reaching GitHub. Machines share no cache: each member's
machine fills its own.

### Downloads

On each member, provision's `cache` effect downloads every asset that the
cache lacks, from the host itself, under these rules:

- The first request goes to the pinned origin. Every hop is HTTPS, and on every
  hop the host checks the server's certificate against its system trust store
  and the certificate's names against the hop's host name.
- A redirect is a 301, 302, 303, 307 or 308 whose `Location` is an absolute
  `https` URL with a DNS host name and no user name or password. A redirect's
  URL may carry a query, as GitHub's signed download links do. At most 5
  redirects, then a 200; any other status ends the download.
- The host sends no cookie, credential or `Authorization` header and keeps no
  cookie that a server sets.
- A `Content-Length` above the pinned size ends the download before the body
  is read. Reading stops at the first byte past the pinned size, and the
  finished file must have the pinned size and SHA-256.
- Each connect and each read waits at most 30 seconds, or less when the effect
  has less time left. All of a member's downloads run inside its `cache`
  effect, which the target's `step_timeout` bounds: 15 minutes unless set, at
  most 2 hours. Filling an empty cache within 15 minutes takes about
  0.66 MB/s; a slower link needs a larger `step_timeout` or the offline fill.
- The host connects directly and ignores `HTTPS_PROXY`, `https_proxy`,
  `ALL_PROXY` and `NO_PROXY`. A host that reaches GitHub only through a proxy
  gets the offline fill below.
- Provision never retries on its own and has no fallback source or mirror. A
  rerun downloads only the assets still missing, because each finished
  download is already in the cache.

Each hop is one `curl` command on the host, with `--max-redirs 0`, so Broil
checks every redirect itself; curl reads no `.curlrc` and gets no proxy
setting. Each download is written to a `.partial-*` file in the version directory and
moves to its cache name only once its size and SHA-256 match, so a cache entry
is always a complete, checked file. A download that ends early names its
origin in the failed asset row's reason; see
[Install the host prerequisites](k3s-create.md#install-the-host-prerequisites).

### Fill the cache offline

A host that cannot reach GitHub gets the three files by hand. Download them
where GitHub is reachable and check them:

```sh
curl -fLO https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s
curl -fLO https://github.com/k3s-io/k3s/releases/download/v1.36.4%2Bk3s1/k3s-airgap-images-amd64.tar.gz
curl -fLO https://github.com/containerd/nerdctl/releases/download/v2.4.4/nerdctl-full-2.4.4-linux-amd64.tar.gz
sha256sum k3s k3s-airgap-images-amd64.tar.gz nerdctl-full-2.4.4-linux-amd64.tar.gz
```

```text
835873f37245fc615f547a2fe2af9402a347875f13fa64a1f136de644955ea3f  k3s
a5a6c970a992ce6ed5801b5fd090aa7edde354a786eb0e7d75b162d0b22901dd  k3s-airgap-images-amd64.tar.gz
736d77feb4f615641dfcc0f4d2a3c6a7aa015012e392a0771f18d1e68cf63772  nerdctl-full-2.4.4-linux-amd64.tar.gz
```

Copy them to the host, and there put them in the cache as root:

```sh
sudo install -d -o root -g root -m 0755 /var/cache/broil /var/cache/broil/k3s /var/cache/broil/k3s/v1.36.4+k3s1
sudo install -o root -g root -m 0644 \
    k3s k3s-airgap-images-amd64.tar.gz nerdctl-full-2.4.4-linux-amd64.tar.gz \
    /var/cache/broil/k3s/v1.36.4+k3s1/
```

The first command also gives existing cache directories the right owner and
mode. Provision then reports every asset row `unchanged` with `source`
`cache`, and its `cache` effect `unchanged`, and downloads nothing. It checks
each file's size and SHA-256 before it uses it, so a wrong or cut-off copy
fails with the file's path.

### Disk space

The cache holds about 595 MB per K3s version. Provision's copies add the K3s
executable (79 MB) under `/usr/local/libexec` and the extracted nerdctl, and
create copies `k3s-airgap` once into K3s's images directory (193 MB), with no
other copy per cluster. An earlier Broil kept a generation of `k3s` and
`k3s-airgap` per cluster (272 MB more); the recreate that moves its target to
this Broil deletes it. Before any effect, provision checks the free space on the cache's
filesystem: room for the missing assets plus 1 GiB must stay free, or the
leaf refuses `readiness: capacity`. A cache that already holds every asset
needs no room. Stale `.partial-*` files count as used space; deleting them by
hand is safe.

To reclaim the space, delete the version directory:

```sh
sudo rm -r /var/cache/broil/k3s/v1.36.4+k3s1
```

The next provision downloads the files again, and create fails its
`bootstrap-cache` check until it has. A directory of an earlier K3s version is
never read again and can be deleted at any time.

### From an earlier Broil

An earlier Broil required a `bootstrap` table with `mode`, `manifest` and
`bundle`. It is now an unknown key: a config that still sets it, whatever it
holds, fails when it loads with
`broil: unknown config key environments.<environment>.k3s.<target>.bootstrap`.
Remove the table. The manifest file and the bundle directory it named are
ordinary project files that Broil never reads, and can be deleted; an earlier
Broil kept no host cache, so the next provision, or a recreate's provision
stage, downloads the three files, or you fill the cache offline first.

## Host prerequisites

Preparation observes each member in declaration order and records a fixed set
of checks. Every check must pass before any host is modified; a failing check
is reported and nothing is repaired, downloaded or installed, and no
connection to an asset origin is opened. A check whose
host utilities do not answer within its budget, or whose output is too large to
inspect, is recorded as `unknown` rather than as a pass or a failure; it blocks
preparation in the same way and tells you that the host, not the declaration,
needs attention. The three network checks compare the host with your
declaration: the member's `interface` and `node_ip`, the API and registration
endpoint hosts and certificate names, and the pod and service CIDRs.

| Check | What the host must provide |
| --- | --- |
| `host-profile` | Ubuntu 24.04, amd64, systemd |
| `canonical-access` | The declared canonical account with its standard home |
| `privilege` | Root, directly or through the declared sudo route |
| `tools` | Every tool of [Tools Broil runs on hosts](#tools-broil-runs-on-hosts) at its fixed path; `/usr/bin/python3` is not required |
| `cgroups` | cgroup v2 with the cpu, memory and pids controllers |
| `kernel` | Overlay filesystem, `br_netfilter` loaded and IPv4 forwarding enabled |
| `swap` | No active swap |
| `capacity` | Two CPUs and 2 GiB for a server, one CPU and 512 MiB for an agent, plus free space on the filesystem of `/var/lib/rancher` for the airgap images file when it is missing and a 1 GiB reserve |
| `destination-storage` | A supported local filesystem (ext4, xfs or btrfs) for the destination directories |
| `interface` | The declared `interface` exists and carries exactly the declared `node_ip` |
| `dns` | Every declared endpoint name (the API and registration endpoint hosts and the certificate names that are not IPv4 addresses) resolves through the host resolver to at least one IPv4 address, none inside the pod or service CIDR; names are looked up in bounded batches under the check's budget |
| `routes` | No route in the main table other than the default route overlaps the declared pod or service CIDR, and every other member's declared `node_ip` is routable |
| `clock` | `timedatectl` reports NTP synchronization |
| `ports` | Nothing listening on the K3s API, registration, etcd, kubelet, ServiceLB (80 and 443) or VXLAN ports |
| `foreign-installation` | No `/etc/rancher/k3s`, `/usr/local/bin/k3s` or K3s units, and no `/var/lib/rancher/k3s` holding anything other than `storage`, the local-path volumes that a recreate keeps, and, on a host this target claims, `agent/images/` with the images file |
| `bootstrap-cache` | The host cache holds `k3s` and `k3s-airgap` under the rules of [the host cache](#the-host-cache), at their pinned sizes |

[`k3s provision`](k3s-create.md#install-the-host-prerequisites) applies the
`kernel`, `swap` and `clock` settings: the `overlay` and `br_netfilter`
modules, IPv4 forwarding, swap off with its units masked, and NTP enabled.
It also fills the host cache that `bootstrap-cache` reads.
Supply the rest, the packages of every tool included, through your normal base
provisioning or `remote provision`.
Preparation itself changes no sysctl, firewall, swap, module, route, service
or host cache entry, downloads nothing, and never calls an installer,
`remote provision` or `k3s provision`. A host that fails
`foreign-installation` fails create's `hosts` stage with recovery `recreate`;
see [Recreate the target](k3s-create.md#recreate-the-target).

The `bootstrap-cache` check reads the cache without its lock and without
hashing: it compares each entry's type, owner, link count, mode and size with
the rules and the pin, and the observed facts gain `cache`, one row per asset
with its path and status `present`, `absent` or `differing`. A `.partial-*`
file or an unknown name in the version directory does not matter. A failed
check stops create's `hosts` stage before any write on any host, with failure
`readiness`, detail `bootstrap-cache` and recovery `provision` naming the
member. On a VM whose cache lost the airgap archive, for example to a reclaim
of disk space, the member's fact names what is missing:

```json
"cache":[{"id":"k3s","path":"/var/cache/broil/k3s/v1.36.4+k3s1/k3s","status":"present"},{"id":"k3s-airgap","path":"/var/cache/broil/k3s/v1.36.4+k3s1/k3s-airgap-images-amd64.tar.gz","status":"absent"}]
```

Run `k3s provision`, which fills the cache, then `k3s create` again. An entry
of the pinned size whose bytes differ passes the check and fails the copy into
K3s's images directory, failure `integrity`, detail `asset`, also with
recovery `provision`: provision then names the wrong entry to delete.

A failed `tools` check also stops create's `hosts` stage before any write on
any host, with failure `readiness`, detail `tools` and recovery `provision`
naming the member. The member's observed facts gain `missing_tools`, one
`{package, path}` row per missing tool in the order of the tool table, for
example after `ipset` was removed:

```json
"missing_tools":[{"package":"ipset","path":"/usr/sbin/ipset"}]
```

`k3s provision` then refuses `readiness: tools` with the packages to add.

## Tools Broil runs on hosts

Besides the K3s executable it installs, Broil runs these Ubuntu tools on
hosts, at these paths. A stock Ubuntu 24.04 holds most of them. Each path is
checked with its links followed, such as Ubuntu's alternatives for `iptables`,
and a path that leads to no executable file counts as missing.

| Ubuntu package | Tools |
| --- | --- |
| `coreutils` | `/usr/bin/cat`, `/usr/bin/chmod`, `/usr/bin/chown`, `/usr/bin/cp`, `/usr/bin/env`, `/usr/bin/head`, `/usr/bin/install`, `/usr/bin/ln`, `/usr/bin/mkdir`, `/usr/bin/mv`, `/usr/bin/rm`, `/usr/bin/sha256sum`, `/usr/bin/stat`, `/usr/bin/sync`, `/usr/bin/timeout` |
| `findutils` | `/usr/bin/find` |
| `util-linux` | `/usr/bin/flock` |
| `mount` | `/usr/bin/umount`, `/usr/sbin/swapoff` |
| `libc-bin` | `/usr/bin/getent` |
| `gzip` | `/usr/bin/gzip` |
| `tar` | `/usr/bin/tar` |
| `curl` | `/usr/bin/curl` |
| `systemd` | `/usr/bin/systemctl`, `/usr/bin/timedatectl` |
| `kmod` | `/usr/sbin/modprobe` |
| `procps` | `/usr/sbin/sysctl` |
| `iproute2` | `/usr/bin/ip`, `/usr/bin/ss` |
| `iptables` | `/usr/sbin/iptables`, `/usr/sbin/ip6tables`, `/usr/sbin/iptables-save` |
| `ipset` | `/usr/sbin/ipset` |
| `nftables` | `/usr/sbin/nft` |
| `sudo` | `/usr/bin/sudo`, only when the target's `privilege` route uses sudo |

`k3s provision` and `create --recreate` check every tool before any effect on
any member, after the `host-profile` check and before the `privilege` check,
and refuse `readiness: tools`, naming each missing tool with its package in
the table's order and each package once:

```text
broil: k3s provision: readiness: tools (vm lacks /usr/sbin/ipset from package ipset, so add ipset to the packages of a remote provision profile of vm, run remote provision -m vm, then run k3s provision local again)
broil: k3s provision: readiness: tools (vm lacks /usr/sbin/ipset from package ipset and /usr/sbin/nft from package nftables, so add ipset and nftables to the packages of a remote provision profile of vm, run remote provision -m vm, then run k3s provision local again)
```

Broil installs no package: the packages belong in the machine's
`remote provision` profile. `/bin/sh` from `dash` is not listed, because every
step runs in it and Ubuntu always installs it.

Each command Broil runs on a host is fixed text with shell-quoted operands.
Tokens and kubeconfig bytes travel only on the SSH session's private stdin and
stdout, never in a command line, the environment or a record. One host lock,
`/var/lib/broil/k3s/mutation.lock`, keeps two Broil processes from changing
one host at once; it lasts as long as the leaf's connection and names no
operation. A leaf that finds it held for more than 30 seconds refuses
`busy: writer` with its own command, for example:

```text
broil: k3s create: busy: writer (the host lock of vm is held by a running broil process, so let it finish or stop it, then run k3s create local again)
```

Broil trusts the SSH account it logs in as and the privilege route it drives:
it does not detect or resist changes that that account or another root program
makes on a member's machine. When someone else may have changed a host as
root, recreate its target.

## Installed executable and action profile

Two further prerequisites are verified by the lifecycle procedures rather
than recorded as preparation checks. `k3s provision` installs both: it
copies the executable from the host cache, verifying its size and SHA-256
against the bootstrap index while it copies, and publishes it at mode `0755`,
and it publishes the profile that Broil carries, verbatim. The executable is a
copy, never a link, so deleting the cache later leaves it intact. Creation
verifies the executable against the profile's `k3s_sha256` and never installs
or replaces it.

| Prerequisite | What the host must provide |
| --- | --- |
| `/usr/local/libexec/broil-k3s` | The pinned K3s executable: a root-owned regular file without group or other write permission whose SHA-256 equals the profile's `k3s_sha256` |
| `/var/lib/broil/k3s/action-profile.json` | The action profile that this Broil ships, root-owned, mode `0600` |

The profile pins what a cluster runs: K3s, nerdctl, the images and the
templates. It also carries `layout`, an integer that Broil raises whenever the
format of a host record or an effect on hosts changes, 1 in this Broil. It
pins no part of Broil itself: the `bodies` mapping, `script_sha256` and the
`host` line that named `/usr/bin/python3` are gone. A target's records bind
the profile's SHA-256 and never Broil's code, so an upgrade of Broil that keeps
the profile keeps every target working. Changing the shipped profile (a
release that pins a new asset or a new `layout`, as this Broil does once for
targets that the Python-based Broil created) changes every selection hash bound
to it, so records prepared under an earlier profile refuse under the new one
by design; no in-place migration exists. Do not replace the profile or clear an existing owner's records to
force admission. An approved [recreate](k3s-create.md#recreate-the-target)
replaces such a target, deleting its records, and installs the new profile.
A new target instead needs unclaimed hosts with no K3s installation, separate
endpoint origins and non-overlapping storage while the old target is
declared; follow the [creation prerequisites](k3s-create.md#establish-the-target-and-its-prerequisites).
[Move a target to this Broil](k3s-create.md#move-a-target-to-this-broil)
shows the recreate.

### What creation consumes

Public [create](k3s-create.md) runs the first-server operation after host
preparation and the initial tokens. That operation downloads nothing. Before
it writes, it checks its prerequisites again: the images file, the token files
and the installed executable. A missing images file refuses `readiness` with
detail `assets`, a missing token file detail `input`, both missing `assets`,
with no host write. It then writes K3s's configuration from your declaration,
an empty service log, the guard's checksum list and the
`broil-k3s.service` unit, each only when missing; the unit's prestart guard,
`ExecStartPre=/usr/bin/sha256sum --check --status
/var/lib/broil/k3s/owners/<owner>/service/guard.sha256`, lets systemd start
K3s only while the executable, its configuration and the unit are the files
that Broil installed. It starts the unit and records the observed cluster
identity only after the API, datastore and node report ready. A repeated
creation observes the existing server and preserves its installation; after an
interrupted one, it finds the files it wrote and starts or observes K3s. It
can finish propagating the cluster identity to other declared members.

The initial `server-token` and `agent-token` are written straight into the
owner's `active/` directory, where K3s's configuration reads them: there is no
inactive copy and no later move. A token file that is present with the same
bytes is left alone; one with other bytes refuses `integrity` and is never
replaced.

### Admin access and later server input

The owned first server is the prerequisite for preparing another server's
tokens. K3s writes its own raw admin kubeconfig with a loopback API address.
Broil verifies that file, then publishes a separate owned admin kubeconfig
for the API endpoint in the declaration. Broil reads the managed file back
over the session's private stdout and verifies the live cluster and node
identity before reading a token. The raw file is never the endpoint offered to
another member.

Server-input preparation is internal: no command runs it on its own, and a
[server join](k3s-server-join.md) writes the tokens it needs inside its own
operation. It reads the source server's join tokens and writes them straight
into the joining server's token directory; it does not join or start that
server. A later join of that server finds them present with the same bytes and
leaves them unchanged.

For an already owned first server in a declared three-server target, the public
[ordered server join](k3s-server-join.md) admits the next declared server. A
successful second-server join is an intermediate two-voter state, not full
declared membership. [Agent joins](k3s-agent-join.md) follow complete server
membership.

If K3s regenerates its raw admin credentials, a join's source preparation
refreshes the managed file after verifying the same declared API, CA, cluster
and node. A creation repeat only observes; it does not refresh it. A
publication that stopped part way leaves its operation `interrupted`, and
running the same leaf again completes it. Do not remove the owned files to
force another preparation.

## Inspect the example declaration

The [example project](examples/k3s/README.md) declares a target with no
`bootstrap` table, because Broil carries every asset pin. Inspecting it needs
no files or hosts:

```sh
broil --file docs/examples/k3s/broil.yaml get --json cfg environments.lab.k3s.demo
```

The result has no `bootstrap` key; the files come from each host's cache when
create runs.

## What preparation records

A preparation is one durable operation with action `prepare-hosts`. `broil k3s
operation list` and `operation show` (see
[operation records and recovery](k3s-operations.md)) present it like any other
operation, with these additional observations:

| Observation | Content |
| --- | --- |
| `bootstrap-recipe` | The complete selection, the bootstrap index's identity and the declared hosts and network the operation was bound to |
| `bootstrap-host` | One member's prerequisite facts, its `cache` and `missing_tools` rows and check results |
| `bootstrap-asset` | The images file's identity and state, `absent` or `verified`, on one member |

Each step names one host procedure: `host:inspect-host` on every member, then,
member by member, `host:claim-host` (the host lock file, the machine claim and
the owner's `ownership.json`, written when absent, required equal when
present) and `host:place-images`. An earlier Broil's `bootstrap-generation`
events and `bootstrap:` steps stay readable. A succeeded operation means every
member is claimed and holds the verified images file. It does not mean K3s is
installed or any service is ready.

## When something fails

A failed prerequisite stops the operation before it writes on any host, so
the remedy is provisioning, followed by `create` again. A `tools` or
`bootstrap-cache` failure and a copy whose bytes differ from the pin all give
recovery `provision`: run `k3s provision <target>`, then `k3s create <target>`.
A copy that fails that way settles its operation `failed`, deletes its
partial and leaves the images file absent, so the next `create`, after the
cache is fixed, copies it. A preparation that stopped part way, such as a lost
connection during a copy, is `interrupted`, with recovery `rerun` naming the
member: running `create` again deletes the partial that the copy left and
copies the file again. Do not remove or edit files under `/var/lib/broil/k3s`
by hand.
