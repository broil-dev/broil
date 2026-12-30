#!/bin/bash
# Copyright 2026 Broil contributors
# SPDX-License-Identifier: Apache-2.0
# scripts/node-ip.sh: prints the node IPv4 address that broil.yaml declares for the VM's member.
set -euo pipefail
broil --file "$BROIL_ROOT/broil.yaml" get --json cfg environments.dev.k3s.local.members | jq -er '.[0].node_ip'
