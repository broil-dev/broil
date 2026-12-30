# Join the next K3s server

An additional server can increase an existing Broil-owned embedded-etcd
cluster's voter count. Broil joins one declared server at a time. After the
second server joins, the three-server target is still incomplete; join the
third before treating the declared server membership as complete.
The server path does not join agents or establish application-service readiness.
For agents after server completion, see [join declared agents](k3s-agent-join.md).

## Before joining

Start in the selected Broil project and run each command in the target's
origin environment, with `broil env <environment>`.
The target must declare exactly three servers in their intended join order.
The first server must already be installed, published and owned by Broil, with
working administrator access. Every declared member must retain its original
machine, node, address, configuration, owner and trusted SSH route. The selected
server needs the tools Broil runs, the airgap images that create copied into
K3s's images directory, and no foreign K3s installation. Configure the
protected server-join credential references and the matching pinned action
profile on every member. See
[host preparation](k3s-bootstrap.md) for these prerequisites.

Public [create](k3s-operations.md#create-and-its-stages) prepares the hosts and
sequences the complete declared membership. These individual join commands
require an existing Broil-owned cluster and never adopt an unowned installation.
Members are joined, never removed or replaced: a member declared after
creation is a declaration change, which only an approved
[recreate](k3s-create.md#recreate-the-target) adopts.

## Join one server

From the project root, replace `lab` and `demo` with your environment and target.
Use the next server's declared Kubernetes node name (`name` in the target's
`members`), which you can find by [inspecting the target declaration](k3s.md#inspect-the-example).
For example, if its `machine` is `node-2` and its `name` is `server-2`, enter
`server-2`:

```sh
broil env lab broil k3s node join demo server-2 --non-interactive
```

Broil checks the complete original member selection, every installed server's
live etcd membership and health, and the destination's absence before it
changes a host. One operation writes the destination's token files straight
into place, starts the destination, verifies the new voter from all installed
servers, then publishes its owned node identity.
A successful command confirms that selected server's join. It does not claim
that all declared servers or services are ready.

For a three-server target, run the same command with the third server only
after the second join succeeds:

```sh
broil env lab broil k3s node join demo server-3 --non-interactive
```

Broil refuses an out-of-order server. Repeating a successful join observes
the existing installation and current voter health; it does not write new
tokens, restart K3s or publish the member again.

## If the operation is incomplete

Use [operation records and recovery](k3s-operations.md) to find the operation
ID and inspect its outcome. An `interrupted` join, after a lost connection, a
deadline or a second interrupt, is finished by running the same
`node join` again: each step checks the hosts first and does only what is
missing, so the rerun starts K3s at most once more and finds the voter it
admitted. `operation show` names that command in `recovery.command`. Keep the
recorded owner files intact. An unavailable voter, learner, unexpected etcd
member or changed configuration requires investigation before another join.
