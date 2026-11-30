#!/bin/sh
# Run the Playwright smoke tests inside the official image (browsers and system
# libraries included), so the host needs nothing but Docker.
set -eu
cd "$(dirname "$0")/.."
DOCKER=${DOCKER:-docker}
VERSION=$(node -p "require('./package.json').devDependencies['@playwright/test']")
exec $DOCKER run --rm --init --ipc=host --user "$(id -u):$(id -g)" \
  -e HOME=/tmp -e CI=1 -v "$PWD:/work" -w /work \
  "mcr.microsoft.com/playwright:v${VERSION}-noble" npx playwright test "$@"
