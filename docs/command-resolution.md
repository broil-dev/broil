# Command Resolution

Broil runs built-in commands only. A command resolves by naming a complete
built-in leaf; nothing else provides a command.

## Rules

1. Leading `--file <path>` pairs are read. The next token is the command.
2. `help`, `version` and `nerdctl` run before any project config is read, so
   they work in any directory.
3. Every other command loads and validates the project config first. A config
   error ends the command with its message and exit `1`.
4. The command and its tokens must name a built-in leaf. Once a leaf is
   selected, it owns every remaining token.
5. A token that names no built-in command is `unknown command <token>`. An
   unknown or incomplete path inside a group is that group's own usage error.
   Both exit `2`.

## Built-In Boundaries

| Built-in | Complete forms | Partial forms |
| --- | --- | --- |
| `run` | `run --help`; otherwise `run <script>` for any first operand | bare `run` |
| `env` | `env --help`; otherwise `env <name>` for any first operand | bare `env` |
| `get` | `get --help`, `get root`, `get name`, `get cfg <dot.path>` | bare `get`, missing or unknown selector |
| `remote` | `remote --help`, `remote <verb> --help`, recognized `remote <verb>` | bare `remote`, unknown second token |
| `secrets` | group and leaf `--help`; each [secrets leaf](secrets.md) | bare group, unknown descendant |
| `image` | `image --help`, `image build --help`, `image build` ([Build project images](images.md)) | bare `image`, any other token after `image` |
| `k3s` | group and leaf `--help`; each [K3s leaf](k3s.md) | bare group, unknown descendant |
| `nerdctl` | `nerdctl [args...]`, every later token passed to nerdctl, `--help` included ([Run images with broil nerdctl](images.md#run-images-with-broil-nerdctl)) | none |
| `help` | `help [topic]` | none |
| `version` | `version` | none |
| root shorthand | `--help`, `--version` | none |

Only an invocation with no arguments prints general help before option parsing.
After `--file <path>` is consumed, a missing command is a usage error.

Command-local help is recognized only at its documented position. For example,
`broil run --help` prints run help, while `broil run build --help` passes
`--help` to the `build` script. `broil help <topic>` names a built-in command
or one of its leaves and groups; any other topic is `unknown help topic
<topic>`.

## Diagnostics

Usage diagnostics exit `2`:

```text
broil: missing command
broil: unknown command deploy
broil: unknown help topic deploy
broil: missing <script> after run
broil: missing <name> after env
broil: unexpected operand extra
broil: missing remote command
broil: unknown remote command check
```

Runtime failures, such as an unreadable config or a failed launch, exit `1`.
A short name for a longer command is a script ([Short names and project
executables](scripts-and-environments.md#short-names-and-project-executables)).
