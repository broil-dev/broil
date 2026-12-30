#!/bin/bash
# Copyright 2026 Broil contributors
# SPDX-License-Identifier: Apache-2.0
# scripts/set-vm-address.sh: writes this VM's IPv4 address and interface, those of its default route, into
# broil.yaml's target. Run it once on a new VM, and again if the VM comes back with another address, then
# recreate the cluster.
set -euo pipefail
cd "$(dirname "$0")/.."
route=$(ip -4 -o route get 1.1.1.1)
address=$(sed -n 's/.* src \([0-9.]*\).*/\1/p' <<<"$route")
interface=$(sed -n 's/.* dev \([^ ]*\).*/\1/p' <<<"$route")
if [[ -z $address || -z $interface ]]; then
  echo "set-vm-address: this VM has no IPv4 default route ($route)" >&2
  exit 1
fi
sed -i -E \
  -e "s|^( +node_ip: ).*|\1$address|" \
  -e "s|^( +interface: ).*|\1$interface|" \
  -e "s|^( +endpoint: https://)[^:]*(:6443)$|\1$address\2|" \
  -e "s|^( +tls_sans: \[).*(\])$|\1$address\2|" \
  -e "s|^( +registration_endpoint: https://)[^:]*(:6443)$|\1$address\2|" \
  broil.yaml
if ! grep -qE "^ +node_ip: $address\$" broil.yaml || ! grep -qE "^ +interface: $interface\$" broil.yaml; then
  echo "set-vm-address: broil.yaml has no node_ip and interface lines to set" >&2
  exit 1
fi
echo "set-vm-address: broil.yaml now declares $address on $interface"
