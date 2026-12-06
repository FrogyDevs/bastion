#!/usr/bin/env bash
# End-to-end enrollment test against the running compose stack.
#
# For each distro image it: adds a server via the CLI, runs the exact install
# command the CLI prints inside a fresh container on the compose network, checks
# the key/cert/rsyslog config on the "server", checks Bastion marks it active,
# checks the token can't be reused, then revokes it.
#
#   scripts/test-enrollment-e2e.sh            (DOCKER="sudo docker" if needed)
#
# Needs: stack up with PUBLIC_URL=http://ui:8080/api (the api only accepts the UI) and RECEIVER_HOST set.
set -euo pipefail

DOCKER=${DOCKER:-docker}
COMPOSE="$DOCKER compose -f deploy/docker-compose.yml"
NETWORK=${NETWORK:-deploy_default}
IMAGES=${IMAGES:-"debian:12 ubuntu:24.04"}
TENANT=e2e-$(date +%s)

cli() { $COMPOSE exec -T api python -m app.cli "$@"; }

cli tenant create --name "E2E $TENANT" --slug "$TENANT" >/dev/null
fail=0
for image in $IMAGES; do
  name="srv-$(echo "$image" | tr ':.' '--')"
  echo "=== $image ($name)"
  cli server add --tenant "$TENANT" --name "$name" >/dev/null
  cmd=$(cli server enroll --tenant "$TENANT" --name "$name" | grep '^f=\$(mktemp)')

  # Run as a non-root user with sudo, like an admin would.
  if ! $DOCKER run --rm --network "$NETWORK" -e CMD="$cmd" "$image" bash -ec '
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq && apt-get install -y -qq curl sudo >/dev/null
      useradd -m admin && echo "admin ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/admin
      su admin -c "$CMD"
      echo "--- checks on the server"
      test "$(stat -c %a /etc/bastion/client.key)" = 600 -o "$(stat -c %a /etc/bastion/client.key)" = 640
      openssl verify -CAfile /etc/bastion/ca.pem /etc/bastion/client.pem
      grep -q "type=\"omrelp\"" /etc/rsyslog.d/60-bastion.conf
      grep -q "tls.authMode=\"name\"" /etc/rsyslog.d/60-bastion.conf
      rsyslogd -N1 -f /etc/rsyslog.conf 2>&1 | tail -1
      echo "--- token reuse must fail"
      if su admin -c "$CMD" 2>/dev/null; then echo "REUSE ACCEPTED"; exit 1; fi
      echo "reuse rejected"
    '; then
    echo "FAIL: $image"; fail=1; continue
  fi

  status=$(cli server list --tenant "$TENANT" | awk -v n="$name" '$1==n {print $2}')
  [ "$status" = "active" ] || { echo "FAIL: status is '$status', expected active"; fail=1; }
  cli server revoke --tenant "$TENANT" --name "$name" --reason "e2e test" >/dev/null
  status=$(cli server list --tenant "$TENANT" | awk -v n="$name" '$1==n {print $2}')
  [ "$status" = "revoked" ] || { echo "FAIL: status is '$status', expected revoked"; fail=1; }
  echo "OK: $image enrolled, active, token single-use, revoked"
done
exit $fail
