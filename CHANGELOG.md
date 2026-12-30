# Changelog

## v0.3.0 - 2026-12-30

- Add `broil image build <image-or-group>... [--tag <tag>] [--push <host>]`, which builds the images that `local_images` declares straight into K3s's containerd, in dependency order and in parallel, so pods use them with no registry. A failed image skips only the images that build on it, `root_context` passes the repository root to every build as a named context, and `FROM broil/baseimage` builds on the one base image that Broil ships.
- Add `broil nerdctl`, which runs the pinned nerdctl on K3s's containerd with every argument passed unchanged, for test suites and tools in local containers.
- Add `broil k3s provision`, which installs the pinned K3s executable, nerdctl, Broil's BuildKit and the kernel settings on every member. It downloads the pinned K3s, airgap and nerdctl files from GitHub into a host cache under `/var/cache/broil/k3s/`, and a cache filled by hand is the offline path.
- Add `broil k3s create --recreate` and `broil k3s reset`, which build a target's cluster again from nothing or empty it of application objects, each approved with the digest of `broil k3s plan <target> --action recreate --observe` or `--action reset --observe`.
- Let an environment that `$extends` another share its machines and K3s targets, so `dev` and `ci` can use one VM and one cluster. Changes to a shared target run from its origin environment.
- Add a reference example in `docs/examples/reference`: two services and a worker, PostgreSQL and Redis, a migration pod, an HTTPS Ingress and test suites in local containers, run on a fresh VM from the release archive alone.
- Drive K3s hosts with fixed commands of standard Ubuntu tools over SSH, with no program of Broil's and no Python on the hosts. Rerunning an interrupted leaf finishes it, and `k3s operation resume` and `retry` are gone. A cluster that an earlier Broil created needs one `broil k3s create --recreate`.
- Install exactly the pins that Broil carries. A K3s target has no bootstrap table, the manifest, the online and bundle modes and the bundle upload are gone, and `k3s create` copies only from the host cache.
- Remove the remote-builder image path with its tools, artifact records, publication and registries catalog, K3s releases with delivery and rollback, the managed registry with its replication and node registries, cert-manager, the K3s views, `k3s reconcile`, credentials inspect and reconcile, operation prune, the `backup` key, configured aliases, `broil/bin` executable commands, `remote check`, and draining, uncordoning, removing and replacing members. K3s runs its own packaged CoreDNS, local-path provisioner, Traefik and ServiceLB.
- Fix `k3s create` on a provisioned machine that is its own member. Provision now makes `/var/lib/broil` root-owned with mode 0700, and an empty `/var/lib/rancher/k3s` left by a removal no longer counts as a foreign installation.
- Raise the bound of a `k3s create` report to 4 MiB.
- Carry the Apache-2.0 source header in every shipped program source, the examples and packaging scripts included.

## v0.2.0 - 2026-11-23

- Add `secrets` commands for SOPS/age encrypted stores, with injection into launched commands, users and teams, rotation with resume and rollback, and optional OpenBao vault access.
- Add `image` commands that build project images and their inferred dependencies on BuildKit builders, publish them to OCI registries, and keep immutable artifact records.
- Add `k3s` commands that create and manage K3s clusters on declared machines, with server and agent membership, networking, ingress, and private-CA certificates.
- Add a managed, authenticated registry for K3s targets, replicated to every member so that each node pulls images from its local copy.
- Add recorded K3s application releases with digest-bound images, delivery to every required node, health checks, and rollback.
- Add drain, removal, and replacement of K3s cluster members, and bounded K3s operation history with pruning.
- Raise the minimum supported Rust version to 1.87.
- Add reproducible packaging of a Linux `tar.gz` release archive whose `broil` binary can be verified by rebuilding it.

## v0.1.0 - 2026-08-31

- Add project-local configuration, environment selection, and `run`/`env` commands for repeatable scripts.
- Add `get` for inspecting resolved project state.
- Add root and environment aliases plus discoverable executable command groups.
- Add deterministic command resolution and config-independent `help` and `version` commands.
- Add remote inventory management with SSH, execution, transfer, trust, readiness, statistics, and provisioning workflows.
- Add protected provisioning with secret input, bounded authentication failures, and a startup progress watchdog.
- Adopt Apache-2.0 licensing and carry third-party notices with the source.
