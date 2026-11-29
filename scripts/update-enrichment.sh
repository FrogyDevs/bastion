#!/usr/bin/env bash
# Download public enrichment data and install it into KMU-SOC (WP-15).
#
# This is the ONLY part of enrichment that uses the network, and it runs when an
# operator starts it (or from a monthly cron job). It downloads public datasets;
# it sends nothing about customers. KMU-SOC itself never connects anywhere for
# enrichment: the worker reads the installed files.
#
#   scripts/update-enrichment.sh                 # download, then install into the stack
#   OFFLINE_DIR=/media/usb scripts/update-enrichment.sh --install-only
#                                                # air-gapped: install files copied by hand
#
# Sources (see docs/enrichment.md for licenses):
#   - DB-IP "IP to Country Lite" and "IP to ASN Lite", monthly, CC BY 4.0
#   - Tor Project bulk exit list, public
#   - Optional: your own lists in $LOCAL_LISTS_DIR/<name>.txt (known_bad, vpn, hosting, ...)
set -euo pipefail

COMPOSE=${COMPOSE:-"docker compose -f deploy/docker-compose.yml"}
WORK=${OFFLINE_DIR:-$(mktemp -d)}
MONTH=${MONTH:-$(date -u +%Y-%m)}
LOCAL_LISTS_DIR=${LOCAL_LISTS_DIR:-deploy/enrichment-lists}
INSTALL_ONLY=0
[[ "${1:-}" == "--install-only" ]] && INSTALL_ONLY=1

fetch() {  # url dest: HTTPS only, size-capped, fails on HTTP errors
  curl --proto '=https' --tlsv1.2 -fsSL --max-filesize 300000000 --retry 2 -o "$2" "$1"
}

if [[ $INSTALL_ONLY == 0 ]]; then
  echo "downloading into $WORK"
  fetch "https://download.db-ip.com/free/dbip-country-lite-${MONTH}.csv.gz" "$WORK/country.csv.gz"
  fetch "https://download.db-ip.com/free/dbip-asn-lite-${MONTH}.csv.gz" "$WORK/asn.csv.gz"
  fetch "https://check.torproject.org/torbulkexitlist" "$WORK/tor_exit.txt"
fi

for f in country.csv.gz asn.csv.gz tor_exit.txt; do
  [[ -s "$WORK/$f" ]] || { echo "missing $WORK/$f" >&2; exit 1; }
done

# The worker holds the data volume. It is read-only with a tmpfs /tmp, so files
# are streamed in over stdin rather than with docker cp.
CID=$($COMPOSE ps -q worker)
[[ -n "$CID" ]] || { echo "worker is not running" >&2; exit 1; }
IN=/tmp/enrich-import
put() { $COMPOSE exec -T worker sh -c "mkdir -p $IN && cat > $IN/$2" < "$1"; }
put "$WORK/country.csv.gz" country.csv.gz
put "$WORK/asn.csv.gz" asn.csv.gz
put "$WORK/tor_exit.txt" tor_exit.txt

run() { $COMPOSE exec -T worker python -m app.cli enrich import "$@"; }
run --country "$IN/country.csv.gz" --asn "$IN/asn.csv.gz" \
    --source "DB-IP Lite $MONTH" --license "CC BY 4.0" --url "https://db-ip.com"
run --list "tor_exit=$IN/tor_exit.txt" \
    --source "Tor bulk exit list $(date -u +%F)" --license "public" \
    --url "https://check.torproject.org/torbulkexitlist"

if [[ -d "$LOCAL_LISTS_DIR" ]]; then
  for f in "$LOCAL_LISTS_DIR"/*.txt; do
    [[ -e "$f" ]] || continue
    name=$(basename "$f" .txt)
    [[ "$name" =~ ^[a-z0-9_-]{1,40}$ ]] || { echo "skipping $f: bad list name" >&2; continue; }
    put "$f" "$name.txt"
    run --list "$name=$IN/$name.txt" --source "local list $name" --license "own data"
  done
fi
$COMPOSE exec -T worker rm -rf "$IN"
$COMPOSE exec -T worker python -m app.cli enrich status
