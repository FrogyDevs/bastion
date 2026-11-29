#!/usr/bin/env bash
# Create the master key that encrypts secrets at rest (CA key, later SSH keys).
#
#   scripts/gen-master-key.sh [path]     (default: deploy/secrets/master.key)
#
# Back this file up separately from database backups: without it, encrypted
# secrets in the database can't be decrypted; with it and a DB dump, they can.
set -euo pipefail

KEY_FILE=${1:-deploy/secrets/master.key}
if [ -e "$KEY_FILE" ]; then
  echo "refusing to overwrite existing $KEY_FILE" >&2
  exit 1
fi
mkdir -p "$(dirname "$KEY_FILE")"
chmod 0700 "$(dirname "$KEY_FILE")"
umask 077
head -c 32 /dev/urandom | base64 > "$KEY_FILE"
chmod 0400 "$KEY_FILE"
echo "wrote $KEY_FILE"
# The api/worker containers run as uid 10001 and read it as a Docker secret.
# Compose bind-mounts file secrets with their host owner, so hand it to 10001.
if [ "$(id -u)" -eq 0 ]; then
  chown 10001:10001 "$KEY_FILE"
else
  echo "now run: sudo chown 10001:10001 $KEY_FILE"
fi
