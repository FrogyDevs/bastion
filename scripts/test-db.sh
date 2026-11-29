#!/usr/bin/env bash
# Start (or stop) a throwaway PostgreSQL for the backend test suite.
#
#   scripts/test-db.sh up     # start on 127.0.0.1:55432 and print TEST_DATABASE_URL
#   scripts/test-db.sh down   # remove the container
#
# Set DOCKER="sudo docker" if your user is not in the docker group.
# The password below is for this local, disposable test container only.
set -euo pipefail

DOCKER=${DOCKER:-docker}
NAME=bastion-test-db
PORT=${TEST_DB_PORT:-55432}
URL="postgresql://postgres:test-only@127.0.0.1:${PORT}/postgres"

case "${1:-up}" in
  up)
    if ! $DOCKER ps --format '{{.Names}}' | grep -qx "$NAME"; then
      $DOCKER run -d --rm --name "$NAME" \
        -e POSTGRES_PASSWORD=test-only \
        -p "127.0.0.1:${PORT}:5432" \
        postgres:16-alpine >/dev/null
    fi
    for _ in $(seq 1 30); do
      if $DOCKER exec "$NAME" pg_isready -U postgres >/dev/null 2>&1; then
        echo "export TEST_DATABASE_URL=${URL}"
        exit 0
      fi
      sleep 1
    done
    echo "test database did not become ready" >&2
    exit 1
    ;;
  down)
    $DOCKER rm -f "$NAME" >/dev/null 2>&1 || true
    ;;
  *)
    echo "usage: $0 up|down" >&2
    exit 2
    ;;
esac
