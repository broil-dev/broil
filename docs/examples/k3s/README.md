# K3s configuration example

This project illustrates a cluster target and its remote inventory.
Use it with the [inspection guide](../../k3s.md) to read configuration without
creating infrastructure. For an operational declaration, work through the
[creation prerequisites](../../k3s-create.md#establish-the-target-and-its-prerequisites)
and replace every illustrative input first.

`lab` is the environment and `demo` is the target. Machine `host` becomes node
`server-1`. K3s's packaged CoreDNS, local-path provisioner, Traefik and
ServiceLB serve the cluster, so the target declares no add-ons.

All addresses and nonexistent file paths are examples. The target declares no
bootstrap files: Broil carries their pins, and `k3s provision` fills each
host's cache. Inspection needs none of these assets to exist. No private key, password or encrypted secret set is
included.
