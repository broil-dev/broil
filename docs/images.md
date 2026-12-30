# Build project images

`broil image build <image-or-group>...` builds the images that `local_images`
declares on the machine running Broil, straight into the containerd of the K3s
running there. Pods use them with no registry, `broil nerdctl` runs them as
local containers, and `--push` also pushes them to a registry. A build keeps
no records: K3s's containerd holds the result.

`image build` is the only `image` command. `broil help image build` shows its
grammar:

```console
$ broil help image build
Usage: broil image build <image-or-group>... [--tag <tag>] [--push <host>]

Build local_images into K3s's containerd, tagged latest unless --tag is given.
--push also pushes each built image, with its first name part replaced by the host.
```

### What the machine needs

A containerd build runs on the machine where you run Broil. That machine must
be a member of a K3s target, with K3s running. `broil k3s provision` installs
the two things a build uses there: a pinned nerdctl under
`/usr/local/libexec/broil-nerdctl/`, and Broil's BuildKit, the service
`broil-buildkit.service`, which starts and stops with K3s (see
[Install the host prerequisites](k3s-create.md#install-the-host-prerequisites)).
On a development VM that is its own controller and only member, these two
commands provision it and start its cluster:

```sh
broil env dev broil k3s provision local
broil env dev broil k3s create local
```

nerdctl runs as root. Run Broil as root, or as a user with passwordless sudo.
Broil runs `sudo -n`, so it never asks for a password. A build needs no
secret store or registry declaration, and it neither reads nor validates
`BROIL_ENV`.

### Declare local images

`local_images` is a top-level map of `broil.yaml`, and the only image
configuration. Each key is an image name, and by default also the directory,
relative to the project root, that holds the image's Dockerfile. A project
with 16 images in two groups declares them like this:

```yaml
local_images:
  root_context: repo-root
  registry.example.com/images/baseimage:     {groups: [ci_base]}
  registry.example.com/images/sharedlib:     {groups: [ci_base]}
  registry.example.com/images/postgres:      {groups: [ci_base]}
  registry.example.com/images/redis:         {groups: [ci_base]}
  registry.example.com/images/media:         {groups: [ci_base]}
  registry.example.com/images/media-relay:   {groups: [ci_base]}
  registry.example.com/images/queue:         {groups: [ci_base]}
  registry.example.com/images/mobile:        {groups: [ci_base]}
  registry.example.com/images/payments-fake: {groups: [ci]}
  registry.example.com/services/web:         {groups: [ci]}
  registry.example.com/services/worker:      {groups: [ci]}
  registry.example.com/tests/test_lint:      {groups: [ci]}
  registry.example.com/tests/test_unit:      {groups: [ci]}
  registry.example.com/tests/test_int:       {groups: [ci]}
  registry.example.com/tests/test_e2e:       {groups: [ci]}
  registry.example.com/tests/test_mobile:    {groups: [ci]}
```

| Key | Value | Default | Meaning |
| --- | --- | --- | --- |
| `root_context` | A name of lowercase letters, digits, `-` and `_`, at most 64 bytes | None | Every build of a local image gets the project root as a named build context with this name |
| `<image name>` | A mapping, possibly empty (`{}`) | | One image. Its name is the local tag the build writes |
| `<image name>.groups` | A non-empty list of group names, each like `root_context` | No groups | The groups the image belongs to |
| `<image name>.context` | A directory relative to the project root | The image name as a path | The build context. Its `Dockerfile` is the one built |

An image name is a lowercase image reference without a tag or digest whose
first part is a registry host: that part contains a `.` or a `:`, or is
`localhost`, as in `registry.example.com/hello` or `localhost:5000/hello`. A
group name never has a host part, so each operand of `broil image build` is
plainly one or the other, and `root_context` is never an image name. A group
exists when at least one image lists it. No other key is accepted at either
level, so `builder`, `contexts`, `args`, `output`, `cache`, `secrets`, `ssh`
and `platforms` are unknown keys of an entry. `local_images` is root-only: an environment cannot declare it. A project
declares at most 256 local images.

One image, with no root context, built from `registry.example.com/hello/Dockerfile`
by `broil image build registry.example.com/hello`:

```yaml
local_images:
  registry.example.com/hello: {}
```

Contexts that differ from the names:

```yaml
local_images:
  root_context: root
  registry.example.com/api:    {context: services/api, groups: [app]}
  registry.example.com/worker: {context: services/worker, groups: [app]}
  registry.example.com/tests:  {context: tests, groups: [app, ci]}
```

`broil image build app` builds all three. `broil image build ci` builds only
`tests`, and the parents it uses must already be in K3s's containerd.

Inspect the declaration with `get cfg`, which opens no context or Dockerfile:

```sh
broil get --json cfg local_images
```

A missing Dockerfile is reported only when a build selects its image.
Configuration errors are reported when the config loads and exit 1:

| Declared | Text after `broil: ` |
| --- | --- |
| `hello: {}` | `image config value at local_images.hello must be an image name whose first part is a registry host, such as registry.example.com/hello` |
| `registry.example.com/Hello: {}` | `image config value at local_images.registry.example.com/Hello must be a lowercase image name` |
| `registry.example.com/hello:1.0: {}` | `image config value at local_images.registry.example.com/hello:1.0 must be an image name without a tag or digest. Pass the tag with --tag` |
| `registry.example.com/hello:` with no value | `image config value at local_images.registry.example.com/hello must be a mapping` |
| `registry.example.com/hello: {builder: k3s}` | `unknown config key local_images.registry.example.com/hello.builder` |
| `registry.example.com/hello: {contexts: {root: .}}` | `unknown config key local_images.registry.example.com/hello.contexts` |
| `registry.example.com/hello: {groups: []}` | `image config value at local_images.registry.example.com/hello.groups must be a non-empty sequence` |
| `registry.example.com/hello: {groups: [Ci]}` | `image config value at local_images.registry.example.com/hello.groups.0 must be a group name` |
| `registry.example.com/hello: {context: /srv/hello}` | `image config value at local_images.registry.example.com/hello.context must be a directory inside the project root` |
| `root_context: repo.root` | `image config value at local_images.root_context must be a context name` |
| `local_images` inside an environment | `unknown config key environments.dev.local_images` |
| `images`, `builders`, `registries` or `tools` at the root | `unknown config key images`, with the key's name |
| `images`, `builders`, `registries` or `tools` inside an environment | `unknown config key environments.dev.images`, with the key's path |

A `context` that is empty, absolute or leads out of the project root through
`..` gets the `context` line. A name under `docker.io/broil/`, which would
overwrite a base that Broil ships, gets the `lowercase image name` line.

### Build

Name images and groups:

```console
$ broil image build ci_base ci
built   broil/baseimage:latest                            1m02s
built   registry.example.com/images/baseimage:latest        41s
built   registry.example.com/images/redis:latest             9s
built   registry.example.com/images/queue:latest             9s
built   registry.example.com/images/postgres:latest       3m18s
…
built   registry.example.com/tests/test_e2e:latest        2m03s
16 images built into K3s's containerd
```

Each operand is an image name or a group, and a group selects every image that
lists it. An image named twice, directly or through a group, builds once. Each
image builds with one `nerdctl build` on Broil's BuildKit and is written into
K3s's containerd, namespace `k8s.io`, as `<image name>:latest`. That is the
store the kubelet reads.

BuildKit's progress goes to stderr, each line led by the image's last name
part (`web | #7 [3/6] RUN bun install`). stdout carries only one line per
image as it finishes, then the total. Broil keeps no cache of its own and runs
BuildKit for every selected image. BuildKit's layer cache makes an unchanged
rebuild fast. nerdctl gets your environment, so proxy variables reach it.
BuildKit's own pulls of base images follow BuildKit's configuration. Broil
adds no `env_vars` of its own, and a build run under `broil env` or
`broil run` sees that environment, as any command does.

Broil reads each selected Dockerfile's `FROM`, `COPY --from` and
`RUN --mount=from=` references. A reference to another `local_images` name,
with any tag, is a **project parent**. A stage of the same Dockerfile, named
with `AS` or by its index, the root context, `scratch`, a reference with a
digest and any other image are not parents.

- A selected image builds after the selected parents it references. Images
  that do not depend on each other build at the same time, up to the
  machine's available parallelism (the number of CPUs Broil may use).
- A parent that you did not select comes from K3s's containerd, with the
  build's tag. When it is missing there, the build refuses before anything
  builds. Broil never fetches a project parent from a registry, so
  `broil image build ci` works once `ci_base` is built.
- Any other base, such as `postgres:16.15-bookworm`, is resolved by BuildKit
  as usual: from K3s's containerd when it is there, otherwise pulled from its
  registry and kept in K3s's containerd.
- A `FROM` whose image is a build argument, such as `FROM ${BASE}`, is
  refused, because its parent cannot be known before the build. Name the base
  image directly. Images that reference each other in a cycle are refused too.

With `root_context` set, every build of a local image gets the project root as
a named build context with that name, so
`COPY --from=repo-root /tools /work/tools` copies from the repository root.
The project root's `.dockerignore` applies to that context, and each image's
own context applies its own `.dockerignore`. Without `root_context`, no root
context is passed. The [reference example](examples/reference/README.md)
builds its API, web app, worker and test image this way, with a root
`.dockerignore` that keeps `local/`, `state/` and the secret store out of the
context.

### Build FROM `broil/baseimage`

An image builds on `broil/baseimage`, the one base image that Broil ships,
with a `FROM` line naming it, as in
`registry.example.com/images/baseimage/Dockerfile`:

```dockerfile
FROM broil/baseimage
```

When a selected image builds from it, the run first builds `broil/baseimage`
from a Dockerfile compiled into Broil and lists it in the output as
`broil/baseimage:latest`. It is `phusion/baseimage:jammy-1.0.1`, pinned by
digest (Ubuntu 22.04 with phusion's init and logging), with these packages:
apt-transport-https, less, vim, psmisc, zip, unzip, wget, curl, git, grep,
iputils-ping, net-tools, sudo, dnsutils and tcptrack. It sets
`LC_CTYPE=C.UTF-8`, `PYTHONIOENCODING=utf-8:surrogateescape` and
`TERM=xterm-256color`. The package versions are the ones the Ubuntu archive
serves when it builds.

It is stored as `docker.io/broil/baseimage:latest` whatever `--tag` says,
because Dockerfiles write `FROM broil/baseimage` without a tag. It builds at
most once per run, is never fetched or pushed, and does not count in the
total. Any other name under `broil/`, and `broil/baseimage` with a tag other
than `latest`, is refused.

### Choose a tag

`--tag <tag>` writes `<image name>:<tag>` in place of `latest`:

```sh
broil image build ci --tag pr-482
```

An unselected parent is looked up with the same tag, so build the parents
with it too. A tag has letters, digits, `_`, `.` and `-`, starts with a
letter, a digit or `_`, and has at most 128 characters. An image whose build
failed or was stopped keeps its previous tag, because nerdctl tags only a
completed build.

### Push to a registry

Log in once with nerdctl's own login, then add `--push` with the registry's
host. The host replaces the first part of each image name:

```console
$ broil nerdctl login registry.example.com
$ broil image build ci --push registry.example.com
built   registry.example.com/services/web:latest          1m40s
pushed  registry.example.com/services/web:latest
…
8 images built into K3s's containerd and pushed to registry.example.com
```

A throwaway registry on the same machine needs no login and no config,
because a loopback host is pushed over plain HTTP:

```console
$ broil nerdctl run -d --name testreg -p 127.0.0.1:5000:5000 registry:2.8.3
$ broil image build registry.example.com/services/web --push localhost:5000
built   registry.example.com/services/web:latest  1m40s
pushed  localhost:5000/services/web:latest
1 image built into K3s's containerd and pushed to localhost:5000
```

- Each image the command built is pushed right after its own build, as
  `<host>/<image name without its first part>:<tag>`. When that name differs
  from the image name, Broil first adds it as a tag in K3s's containerd, and
  the tag stays.
- `--push` takes a host with an optional port, such as `registry.example.com`
  or `localhost:5000`. A scheme or a path, as in `https://registry.example.com`,
  is a usage error.
- `localhost`, `127.0.0.1` and `[::1]`, with any port, are pushed over plain
  HTTP. Every other host uses HTTPS with the machine's trusted CAs. A
  registry with a private CA needs that CA in the machine's trust store.
- The login is the one that `broil nerdctl login <host>` saved, in
  `$DOCKER_CONFIG/config.json`, or `~/.docker/config.json` of the calling
  user. Through sudo, nerdctl writes that file as root.
- Unselected parents and `broil/baseimage` are never pushed. A failed push
  skips nothing, because the images that depend on it need only its build.

Built images exist only on the machine that built them. A pod scheduled on
another member cannot find them, so a cluster with more than one member
pushes, and its pods pull from the registry.

### Read the output

stdout has one line per image when it finishes, then one total line. Each line
is a word, padded to 8 columns, then the image reference, padded to line up,
then the detail:

| Line | Detail |
| --- | --- |
| `built   <ref>` | The build's wall time, such as `9s`, `3m18s` or `1h02m07s` |
| `pushed  <pushed ref>` | None |
| `failed  <ref>` | The wall time of a failed build, `(push refused: <reason>)` for a failed push, or `(stopped)` for a build that a signal stopped |
| `skipped <ref>` | `(needs <image>)`, the failed image it depends on, directly or through other images, or `(stopped)` for an image that a signal kept from starting |

The total counts the project's images, never `broil/baseimage`:
`1 image built into K3s's containerd`, or `<n> images built into K3s's containerd`.
With `--push`, when every built image was pushed and nothing failed or was
skipped, it ends ` and pushed to <host>`. Otherwise it adds each of these that
is not 0, in this order: `, <n> pushed to <host>`, `, <n> failed`,
`, <n> skipped` and `, <n> push failed`.

When an image fails, images already running finish, images that depend on it
are skipped, and independent images still build. The command exits 1 after
the summary and one stderr line:

```console
$ broil image build ci_base ci
built   broil/baseimage:latest                            1m02s
built   registry.example.com/images/baseimage:latest        41s
failed  registry.example.com/images/sharedlib:latest        18s
skipped registry.example.com/services/web:latest          (needs registry.example.com/images/sharedlib)
skipped registry.example.com/services/worker:latest       (needs registry.example.com/images/sharedlib)
built   registry.example.com/images/postgres:latest       3m18s
…
13 images built into K3s's containerd, 1 failed, 2 skipped
broil: tool: image build: registry.example.com/images/sharedlib failed (nerdctl build exited 1). Its BuildKit output is above
$ echo $?
1
```

A refused push:

```console
$ broil image build registry.example.com/services/web --push registry.example.com
built   registry.example.com/services/web:latest  1m40s
failed  registry.example.com/services/web:latest  (push refused: 401 Unauthorized)
1 image built into K3s's containerd, 1 push failed
broil: credential: image build: registry.example.com refused the push of services/web (401 Unauthorized). Log in with broil nerdctl login registry.example.com
```

SIGINT or SIGTERM stops every running build, skips the images not started,
prints the summary and exits 1. A second signal changes nothing.

A containerd build writes nothing under `state/`, records no operation and
keeps no file after it ends. K3s's containerd holds the result. There is no
`--format json`, because there is no record to report.

### When a build refuses

Usage errors exit 2:

```text
broil: missing <image-or-group> after image build
broil: unknown image build option --target
broil: missing value for image option --push
broil: repeated image option --push
broil: invalid image --push value https://registry.example.com
broil: invalid image --tag value Latest!
broil: unknown image command image publish
broil: incomplete image command image
```

The first line is `broil image build` with no operand. Every option other
than `--tag` and `--push` gives the second line with its own name. A `--`
makes every later token an operand. Any `image` path other than `image build`
gives the seventh line with its path, and `broil image` alone gives the last.

Refusals and failures exit 1 with one stderr line. A refusal comes before any
build and prints nothing on stdout. A failure follows the summary:

| When | stderr |
| --- | --- |
| No local image declared | `broil: configuration: image build: this project declares no local_images` |
| An unknown operand | `broil: configuration: image build: ci_bse is not an image or a group of local_images` |
| A missing Dockerfile | `broil: configuration: image build: registry.example.com/services/web has no Dockerfile at registry.example.com/services/web/Dockerfile` |
| An unselected parent is not in K3s's containerd | `broil: configuration: image build: registry.example.com/services/web builds FROM registry.example.com/images/sharedlib:latest, which is not in K3s's containerd. Select it too (it is in group ci_base), or build it first` |
| A cycle | `broil: configuration: image build: registry.example.com/a and registry.example.com/b reference each other (a, b, a)` |
| A variable base | `broil: configuration: image build: registry.example.com/api/Dockerfile line 3 has FROM ${BASE}. Name the base image directly` |
| Another base under `broil/` | `broil: configuration: image build: registry.example.com/api builds FROM broil/rustimage, and broil ships only broil/baseimage` |
| This machine has no Broil nerdctl | `broil: tool: broil's nerdctl is not installed on this machine. Run broil k3s provision for a target this machine is a member of` |
| K3s is not running here | `broil: capability: K3s's containerd is not running on this machine (no /run/k3s/containerd/containerd.sock). Start K3s with broil k3s create, or run this on a member` |
| Broil's BuildKit is not running | `broil: capability: broil-buildkit.service is not running. It starts with K3s, so check systemctl status broil-buildkit` |
| sudo asks for a password | `broil: capability: sudo asks for a password. Allow passwordless sudo for this user, or run as root` |
| sudo is not installed | `broil: capability: nerdctl needs root and sudo is not installed. Run as root` |
| One image failed | `broil: tool: image build: registry.example.com/images/sharedlib failed (nerdctl build exited 1). Its BuildKit output is above` |
| Several images failed | `broil: tool: image build: 3 images failed. Their BuildKit output is above` |
| A push was refused | `broil: credential: image build: registry.example.com refused the push of services/web (401 Unauthorized). Log in with broil nerdctl login registry.example.com` |
| The registry did not answer | `broil: publication: image build: localhost:5000 did not answer the push of services/web (connection refused)` |
| A push failed another way, such as a certificate this machine does not trust | `broil: publication: image build: the push of services/web to registry.example.com failed (nerdctl push exited 1). Its nerdctl output is above` |
| Interrupted | `broil: cancellation: image build: stopped by SIGINT. 4 images built, 2 stopped, 10 not started` |

A push is refused for `401 Unauthorized` or `403 Forbidden`. The registry did
not answer for `connection refused`, `no such host`, `i/o timeout` or
`connection reset`. A failed `nerdctl tag` before a push fails that push with
`(push refused: nerdctl tag exited <n>)`. A build that a signal ended says
`was killed by <signal>` in place of `exited <n>`. Counts are of the project's
images. A failure of `broil/baseimage` alone gives the one-image line naming
it. When more than one image failed, its build or its push, the line is the
"several" one, of class `tool` when a build failed and otherwise of the
first failed push's class. An interruption takes precedence over every
failure.

Two rarer refusals report a check that could not complete:
`broil: tool: image build: nerdctl image inspect <parent>:<tag> exited <n>`
when looking up an unselected parent fails, and
`broil: capability: cannot check K3s's containerd on this machine (test exited <n>)`
when the socket check itself fails. A Dockerfile larger than 1 MiB, or one
with more than 256 references, is a `configuration` refusal that names the
bound.

### Run images with `broil nerdctl`

`broil nerdctl` runs the nerdctl that provision installed, on K3s's containerd
in namespace `k8s.io`, with every argument passed unchanged. A project's
scripts call it as they would call nerdctl:

```yaml
scripts:
  test_unit: |
    set -euo pipefail
    broil nerdctl run --rm --tmpfs /tmp:rw,exec,size=2g registry.example.com/tests/test_unit bash /work/tests/test_unit/test.sh "$@"
```

```console
$ broil env dev broil run test_unit tests/test_unit/api.test.ts
… the suite's own output …
$ echo $?
1
```

- Broil replaces itself with nerdctl, so nerdctl's exit status and signals
  are the command's.
- It reads no project config and works in any directory, inside `broil run`
  and `broil env` or outside them.
- Your environment is kept, through sudo too, so `-e APP_HOST` passes the
  value from the active environment's `env_vars`.
- Broil adds `--address /run/k3s/containerd/containerd.sock`,
  `--namespace k8s.io` and the paths of its own installation (data root, CNI
  plugins and network config) before your arguments. An argument of yours that
  sets one of these wins, as in nerdctl. Broil points nerdctl at an empty
  `nerdctl.toml`, so `/etc/nerdctl/nerdctl.toml` never applies.
- The default bridge network is nerdctl's own, `nerdctl0` on `10.4.0.0/24`,
  outside K3s's default pod and service ranges. `--network host` uses the
  machine's own network. Neither changes K3s's network or its
  NetworkPolicies.
- A container runs as its image's user unless you pass `--user`. Files it
  writes into a bind mount belong to that user.
- `broil nerdctl --help` and `broil nerdctl run --help` show nerdctl's own
  help. `broil help nerdctl` shows Broil's.

Another nerdctl installed on the machine shares the bridge `nerdctl0` and
`/var/lib/cni/networks/bridge` with Broil's. Remove it before you use Broil's.
The nerdctl, K3s and sudo refusals above apply to `broil nerdctl` too, before
nerdctl starts. After that every exit is nerdctl's.
