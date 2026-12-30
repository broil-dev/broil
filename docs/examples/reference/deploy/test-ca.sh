#!/bin/bash
# Copyright 2026 Broil contributors
# SPDX-License-Identifier: Apache-2.0
# deploy/test-ca.sh: makes the active environment's test CA and the certificate of its app and API hosts, once,
# under local/tls/<environment>/. local/ stays out of version control and out of every build context.
set -euo pipefail
dir="$BROIL_ROOT/local/tls/$REFERENCE_ENV"
if [[ -f $dir/tls.crt ]]; then exit 0; fi
install -d -m 0700 "$dir"
# openssl prints progress on stderr: it is shown only when a step fails.
quiet() {
  local out
  if ! out=$("$@" 2>&1); then
    printf '%s\n' "$out" >&2
    return 1
  fi
}
quiet openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=Reference $REFERENCE_ENV test CA" \
  -keyout "$dir/ca.key" -out "$dir/ca.crt"
quiet openssl req -newkey rsa:2048 -nodes -subj "/CN=app.$REFERENCE_DOMAIN" \
  -keyout "$dir/tls.key" -out "$dir/tls.csr"
printf 'subjectAltName=DNS:app.%s,DNS:api.%s\n' "$REFERENCE_DOMAIN" "$REFERENCE_DOMAIN" >"$dir/san.ext"
quiet openssl x509 -req -in "$dir/tls.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial -days 365 \
  -extfile "$dir/san.ext" -out "$dir/tls.crt"
echo "test-ca: made the $REFERENCE_ENV test CA and the certificate of app.$REFERENCE_DOMAIN and api.$REFERENCE_DOMAIN"
