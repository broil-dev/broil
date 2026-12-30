# Join declared K3s agents

An agent adds workload capacity to an existing Broil-owned K3s cluster. Broil
joins agents in declaration order after all declared servers are owned and
healthy. A **wave** is up to `agent_wave_size` consecutive agents. Broil joins
each member separately, then checks the whole installed prefix before starting
another wave. This confirms node membership; it does not establish application
service readiness.

## Before joining

Start in the selected Broil project and run each command in the target's
origin environment, with `broil env <environment>`. The first server and
any other declared servers must have completed their joins. Keep the original
member declaration, trusted routes, endpoint, bootstrap assets and owned state.
Each agent needs the tools Broil runs, the airgap images that create copied
into K3s's images directory, no foreign K3s installation, and protected
`agent-token` references and matching pinned action profiles on the source and
destination. The first server remains the fixed source. See
[host preparation](k3s-bootstrap.md) and [server joining](k3s-server-join.md).

Public [create](k3s-operations.md#create-and-its-stages) prepares the hosts and
sequences the complete declared membership. These individual join commands
require an existing Broil-owned cluster and never adopt an unowned installation.
Members are joined, never removed or replaced: a member declared after
creation is a declaration change, which only an approved
[recreate](k3s-create.md#recreate-the-target) adopts.

## Join the next agent

From the project root, replace `lab` and `demo` with your environment and
target. Use the next agent's declared Kubernetes node `name`, rather than its
inventory `machine`. Find it by [inspecting the target declaration](k3s.md#inspect-the-example).
For example, when the agent's machine is `node-4` and its name is `agent-1`:

```sh
broil env lab broil k3s node join demo agent-1 --non-interactive
```

Broil checks the original member set and installed prefix, writes the agent's
token file straight into place, starts the agent service, and confirms
the new node's identity and readiness from the first server. A successful
single join confirms that agent and all earlier installed members. Repeating
the same successful join observes the owned installation without restarting
the agent or writing new tokens.

To join all remaining declared agents, use:

```sh
broil env lab broil k3s node join-agents demo --non-interactive
```

The batch uses the configured wave width, up to 16. It stops at the first
failed, incomplete or uncertain agent or wave gate. Success confirms the
complete original member set with exact node identities and readiness. An
unavailable later member remains required; Broil does not reduce the target
to the members that happened to respond.

## If a join stops

Use [operation records and recovery](k3s-operations.md) to inspect the
recorded operation and its outcome. An `interrupted` join, after a lost
connection, a deadline or a second interrupt, is finished by running the same
leaf again: `node join-agents` for an agent of a wave, otherwise `node join`
with that agent. Each step checks the hosts first and does only what is
missing, so the rerun starts each agent at most once more. `operation show`
names that command in `recovery.command`. Keep the owner records intact.
Resolve an unavailable node, changed identity or foreign member before
starting another wave. A later batch invocation finishes a partial wave and
keeps its boundary until a fresh wave gate.
