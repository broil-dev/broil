# K3s pins and profile

The files that Broil compiles into its executable for K3s targets are the
inputs listed below. They are not a supported installer of their own, and none
of them runs on a host.

Broil runs no program of its own on a host. It drives each member's machine
over SSH with fixed commands of standard Ubuntu tools, run as root through the
target's `privilege` route, and its Rust code on the controller decides every
step. A host needs no Python. The tools and their packages are listed in
[Tools Broil runs on hosts](../../docs/k3s-bootstrap.md#tools-broil-runs-on-hosts).

`action-profile.json` is the action profile that provision publishes at
`/var/lib/broil/k3s/action-profile.json`. It pins what a cluster runs and
pins no part of Broil itself:

- `k3s_version` and `k3s_sha256`: the K3s release and its executable.
- `nerdctl`: `{sha256, size, version}` of the nerdctl-full archive.
- `network_images`: the digests of the images of K3s's packaged CoreDNS and
  local-path-provisioner.
- `network_templates`: the SHA-256 of the templates under `templates/`, the
  CoreDNS and local-storage sources that K3s's packaged manifests come from.
- `root`, `/var/lib/broil/k3s`, and `tool`, `/usr/local/libexec/broil-k3s`:
  the fixed host paths.
- `layout`: an integer, 1, that Broil raises whenever the format of a host
  record, the text of a K3s unit or its configuration rendering, or any other
  effect on hosts changes in a way that an existing cluster's host does not
  already hold.
- `schema`, `secret_name`, `selection_projection`, `token_ca` and the other
  descriptive keys, unchanged.

The profile has no `bodies` mapping, no `script_sha256` and no `host` key:
the Python host bodies and the service guard script that earlier versions
pinned there no longer exist. A target's records bind the profile's SHA-256
and never Broil's code, so a release that keeps this file keeps every cluster
working. A release that changes it, by a new pin or a new `layout`, needs one
`k3s create <target> --recreate` per target and must say so in its CHANGELOG
entry.

K3s runs its packaged add-ons from the official airgap archive; only
metrics-server is disabled. `bootstrap-index.lock.json` pins exactly three
upstream files: the official `v1.36.4+k3s1` amd64 executable `k3s`, its
airgap archive `k3s-airgap`, and the nerdctl-full release archive `nerdctl`,
each with its upstream origin, size and SHA-256; a project supplies none of
them. Provision downloads them into each host's cache
`/var/cache/broil/k3s/<version>/` and installs the executable and nerdctl from
there, and create copies `k3s-airgap` straight into K3s's images directory.
`airgap-descriptor-policy.lock.json` enumerates the image index entries that
the official airgap archive names without containing them, which its
source-time verification admits for that one archive.
`profile.lock.json` records the K3s upstream revision and the exact executable
and airgap archive identities, and names `v1.36.4+k3s1` as the only version for
fresh installation; no moving channel is resolved.
`published-provenance.lock.json` inventories the contents of the executable's
embedded archive, the airgap images and their published packaging sources.

`upstream-assets.py` is a source-only fixture and is not carried in a release.

Credentials and service state that Broil places on a host are in external
custody there: owner-only token files, root-owned K3s storage and private
service logs. Tokens travel only on the SSH session's private stdin and
stdout. Upstream tools do not promise memory erasure. Rust scalars and private
transport buffers use the existing zeroizing owners. A successful process exit
or unlink does not prove erasure of external copies, crash residue or backups.
