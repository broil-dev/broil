# Reference example: a project on one VM

This project has the shape of a TypeScript product that Broil builds, runs
and deploys:

- two services and a worker built from Dockerfiles that copy shared code from
  the project root
- PostgreSQL and Redis on hostPath data directories, with a migration pod that
  runs before the apps
- an Ingress served by K3s's Traefik with a test CA's certificate, and a UDP
  host port
- environments `dev` and `ci` sharing one VM and one K3s cluster
- test suites run as local containers, with the working tree mounted over the
  test image in `dev`.

Everything below runs on a fresh Ubuntu 24.04 x86_64 VM, from a copy of this
directory, with `broil` from a release archive as the only Broil artifact.
Broil's CI runs every `sh` block of this file, in order, on such a VM.

| Path | What it is |
| --- | --- |
| `broil.yaml` | The VM, the K3s target `local`, the images, the secret store, and `dev` and `ci` with their scripts |
| `shared/` | Code that every service and the tests use, copied from the root context `reference-root` |
| `services/api/` | The API (Bun, PostgreSQL through `Bun.sql`, Redis) and its migration |
| `services/web/` | The web app |
| `services/worker/` | The worker: it finishes queued jobs and echoes UDP on its host port |
| `tests/` | The test image and the `lint`, `unit` and `int` suites |
| `deploy/` | The deploy script, its manifests, the migration pod and the checks |
| `scripts/` | The suite runner and the VM address helpers |
| `local/` | Made on the VM and kept out of version control and every build: the SSH key, the test CAs and the kubeconfig |

The images build from `oven/bun`, and the cluster runs `postgres` and `redis`,
each pinned by digest and pulled from Docker Hub. Provision downloads K3s's
files from GitHub, so the VM needs to reach Docker Hub and GitHub.

## Prepare the VM

Work from this directory as a user with passwordless sudo. Install the tools
that Broil runs on hosts and that the scripts use, and make the account
`broil`, which Broil's SSH route to the VM uses, with a key that needs no
passphrase:

```sh
sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -yq openssh-server curl jq openssl iproute2 iptables ipset nftables netcat-openbsd
sudo useradd -m -s /bin/bash broil
echo 'broil ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/broil >/dev/null
sudo chmod 0440 /etc/sudoers.d/broil
install -d -m 0700 local local/ssh
ssh-keygen -q -t ed25519 -N '' -C broil@reference -f local/ssh/id_ed25519
sudo install -d -o broil -g broil -m 0700 /home/broil/.ssh
sudo install -o broil -g broil -m 0600 local/ssh/id_ed25519.pub /home/broil/.ssh/authorized_keys
```

These commands do by hand what `broil remote provision` does for a remote
machine: the packages, the account and its key. `remote provision` also
hardens the machine's SSH server and starts from an account of its own, which
a VM that is its own controller does not need.

Download `broil-<version>-x86_64-unknown-linux-gnu.tar.gz` and its
`SHA256SUMS` from the release into `~/Downloads`, then check and install it:

```sh
(cd ~/Downloads && sha256sum -c SHA256SUMS && tar -xzf broil-*-x86_64-unknown-linux-gnu.tar.gz &&
  sudo install -m 0755 broil-*-x86_64-unknown-linux-gnu/broil /usr/local/bin/broil)
broil version
```

## Create the secret store

The cluster's server and agent tokens and the database password live in the
project's [secret store](../../secrets.md), in set `reference/vm`, which both
environments use. `init` asks for a new passphrase twice, and each `set` asks
for its value and a confirmation. Each K3s token is 64 lowercase hexadecimal
characters, and the two differ: make each with `openssl rand -hex 32`. The
database password is any value:

```sh
broil secrets init --identity dev
broil secrets set server-token --set vm
broil secrets set agent-token --set vm
broil secrets set db-password --set vm
```

Each Broil command that reads the store asks for the passphrase at the
terminal, so a person running these steps types it often.
`broil env dev broil run deploy` asks once for `broil env` and once for
`broil run`, and `broil env dev broil k3s create local` asks once for
`broil env` and once for each token. When your launcher or credential manager
supplies `BROIL_SECRETS_PASSPHRASE`, a `broil env` command reads it from there
and only the Broil command it launches asks. Commit
`broil/secrets` in a real project: it holds only ciphertext and public
recipients.

## Create the cluster

`scripts/set-vm-address.sh` writes the address and interface of the VM's
default route into the target's `node_ip`, `interface`, API endpoint, TLS SANs
and registration endpoint. Then enroll the VM's host key and install Broil's
pinned K3s prerequisites, as [the creation guide](../../k3s-create.md#build-a-vm-image-and-start-a-session)
describes:

```sh
scripts/set-vm-address.sh
FINGERPRINT=$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')
broil env dev broil remote trust -m vm --fingerprint "$FINGERPRINT"
broil env dev broil k3s provision local
```

Provision downloads the three pinned K3s files into the VM's host cache, unless
the cache already holds them, and installs the K3s executable, nerdctl and
BuildKit. Create the cluster and export administrator access for the scripts:

```sh
broil env dev broil k3s create local
install -d -m 0700 local/k3s
broil env dev broil k3s access export local --output local/k3s/local.yaml
```

The member declares the label `reference.test/data=true`, which K3s sets when
the node starts, so the data workloads' node selector needs no labelling step.

## Build and deploy

`broil image build` builds the `app` group (the API, the web app and the
worker) and the `test` group into K3s's containerd. Each Dockerfile copies
`shared/` from the root context `reference-root`, and the root
`.dockerignore` keeps `local/`, `state/` and the secret store out of that
context:

```sh
broil image build app test
broil env dev broil run deploy
broil env ci broil run deploy
```

`deploy/deploy.sh` deploys the active environment into its own namespace,
`reference-dev` or `reference-ci`, with its own hosts under
`dev.reference.test` or `ci.reference.test` and its own UDP host port, 7882 or
7892:

1. It makes the environment's test CA and certificate once, under
   `local/tls/<environment>/`, and applies the namespace, the TLS Secret and
   the database password from the secret store, which reaches `kubectl` on
   stdin.
2. It applies PostgreSQL and Redis, each on a hostPath directory under
   `/var/lib/reference/<environment>/`, with a NetworkPolicy that admits only
   pods labelled `reference.test/db-client=true`, and waits until both are
   ready.
3. `deploy/migrate.sh` runs the migration as one pod of the API's image,
   follows its log and deletes it once it has ended, as in
   [Run a one-off migration pod](../../k3s-manage.md#run-a-one-off-migration-pod).
   The migration takes the database's own lock and can run again.
4. It applies the apps and the Ingress, restarts the apps, so a rebuilt
   `latest` image is picked up, and waits for their rollout.

The manifests use the local `latest` images with `imagePullPolicy: Never`,
because images that `broil image build` wrote into K3s's containerd need no
registry on a one-member target. The guide pins a migration image by digest
because a registry tag can move between a build and a deploy. Here the image is
the one `broil image build` has just written into the node's containerd.

## Run the test suites

Each suite runs in a container from the test image through `broil nerdctl run`,
with `--tmpfs`, `--shm-size`, `--user` and, for `lint` and `unit`,
`--network host`. `int` runs against the environment's deployment through
Traefik, with the environment's test CA:

```sh
broil env dev broil run test_lint
broil env dev broil run test_unit
broil env dev broil run test_int
broil env ci broil run test_int
```

In `dev`, `scripts/run-suite.sh` mounts `shared/`, `services/` and `tests/` over
the image's copies, so a rerun sees an edit without a rebuild. A new test file
runs at once:

```sh
cp tests/unit/greeting.test.ts tests/unit/live-edit.test.ts
broil env dev broil run test_unit 2>&1 | grep -F live-edit.test.ts
rm tests/unit/live-edit.test.ts
```

`ci` mounts nothing and runs what the image holds.

## Check the deployments

`deploy/check.sh` checks from the VM what the suites do not: HTTPS to the
environment's hosts verifies against its test CA, the UDP host port echoes,
the workloads are in the environment's namespace, no migration pod is left,
and the NetworkPolicy admits a database client to PostgreSQL and drops a pod
without the label:

```sh
broil env dev broil run check
broil env ci broil run check
```

## Recreate the cluster

A recreate removes the cluster and its images, keeps the hostPath data
directories, and creates the cluster again under one approval, as
[Recreate the target](../../k3s-create.md#recreate-the-target) describes. Run
it when the VM comes back with another address (run
`scripts/set-vm-address.sh` first) or to start from an empty cluster. Export
access again, build the images again and deploy:

```sh
APPROVAL=$(broil env dev broil k3s plan local --action recreate --observe --format json | jq -r .approval)
broil env dev broil k3s create local --recreate --approve "$APPROVAL"
rm local/k3s/local.yaml
broil env dev broil k3s access export local --output local/k3s/local.yaml
broil image build app test
broil env dev broil run deploy
broil env dev broil run test_int
broil env dev broil run check
```

PostgreSQL starts on its kept data directory, so the migration finds its
schema in place and the greeting it created is still there. Deploy `ci` the
same way when you need it.
