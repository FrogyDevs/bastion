# Offline enrichment (WP-15)

Bastion adds context to every alert and incident without sending anything
anywhere. Lookups read local files only, and a test fails if enrichment opens a
socket (`tests/test_enrich.py`, `no_network`).

## What is attached

Each alert gets an `enrichment` object when the worker first sees it (between
detection and grouping), and again if the finding later grows:

| Section   | Content | Source |
|-----------|---------|--------|
| `ips`     | country, ASN and AS name, matching lists (`tor_exit`, `hosting`, `vpn`, `known_bad`, any list you add), `private` for local addresses | geo database + lists |
| `users`   | `protected`, `admin` (admin group or successful sudo), usual source IPs and countries, logins and sudo commands in the last 30 days, all from events **before** the alert | the tenant's own events |
| `servers` | name, role, criticality, maintenance windows, `in_maintenance` at the alert's time, `from_admin_network` | admin settings |
| `flags`   | short summary for triage: `tor_exit`, `hosting`, `protected_account`, `admin_account`, `critical_server`, `in_maintenance_window`, `from_admin_network`, ... | derived |
| `source`  | when the data was imported and which parts were available | manifest |

An incident's `enrichment` is the merge of its alerts. Events also get
`src_country` and `src_asn` at normalization, so rules can use them. R04
raises a new network in a country the user has never logged in from to medium
(`new_country`, on by default; without geo data nothing changes).

All context is scoped by tenant. A user's history only comes from that
tenant's events, and server context only from that tenant's servers.

## Data sources and licenses

| Data | Source | License | Update |
|------|--------|---------|--------|
| Country | DB-IP "IP to Country Lite" (CSV) | CC BY 4.0: attribution "IP Geolocation by DB-IP" (https://db-ip.com) must be shown where the data is displayed | monthly |
| ASN | DB-IP "IP to ASN Lite" (CSV) | CC BY 4.0, same attribution | monthly |
| Tor exits | Tor Project bulk exit list | public | daily to weekly |
| Own lists | `deploy/enrichment-lists/<name>.txt`: one IP or CIDR per line, `#` comments | your data | as needed |

DB-IP Lite was chosen over MaxMind GeoLite2 because it needs no account and its
license allows bundling and redistribution with attribution. GeoLite2 needs a
license key and its EULA limits redistribution. Lite data is accurate at
country level, which is all Bastion uses. The UI (WP-22) must show the DB-IP
attribution next to geo data. Hosting and VPN lists have no free source of good
quality, so they are left to the operator.

`enrich status` shows each installed file's source, license and installation
time from `manifest.json`.

## Updating

```
scripts/update-enrichment.sh                     # download (HTTPS) and install into the running stack
OFFLINE_DIR=/path scripts/update-enrichment.sh --install-only   # air-gapped: files copied by hand
```

The script is the only enrichment component that uses the network. An
operator runs it, or it runs from a monthly cron job on the host. It
downloads public datasets and sends nothing about customers. It streams the
files into the worker and runs `python -m app.cli enrich import`, which:

1. checks size, source name and license for every file;
2. builds the new set in a temporary directory next to the old one (files not
   named in this import are kept);
3. loads it to validate it (bad rows are counted and reported, an empty
   country or ASN file is rejected);
4. writes `manifest.json` and swaps the directory in atomically.

The worker checks the manifest every five minutes and reloads when it changed.
Data lives in the `enrichment-data` volume (`/var/lib/bastion/enrichment`,
override with `ENRICH_DATA_DIR`).

Air-gapped installs: download `dbip-country-lite-YYYY-MM.csv.gz`,
`dbip-asn-lite-YYYY-MM.csv.gz` and `torbulkexitlist` on another machine, save
them as `country.csv.gz`, `asn.csv.gz` and `tor_exit.txt` in one directory, and
run the script with `OFFLINE_DIR` and `--install-only`.

## Missing data

Nothing fails when data is missing. Without the directory, a database or a
list, lookups return empty fields, `source` says what was missing, a warning
is logged once per load, and `enrich status` lists the warnings. Rules that use
geo (R04's country check) behave exactly as before.

## Server and user context

```
python -m app.cli server context --tenant alpha --name web1 \
    --role web --criticality high \
    --maintenance "sun 02:00-04:00" --maintenance "mon-fri 22:00-23:00" \
    --admin-net 192.0.2.0/28
python -m app.cli server context --tenant alpha --name web1 --clear maintenance
python -m app.cli tenant protected --tenant alpha --add breakglass
```

- Roles: web, mail, db, file, app, dns, proxy, backup, monitoring, other.
  Criticality: low, normal (default), high, critical.
- Maintenance windows are weekly and in UTC: `<days> HH:MM-HH:MM`, where days
  are `mon`…`sun`, ranges (`mon-fri`, `fri-mon` wraps) and lists
  (`mon,wed`). An end before the start runs past midnight
  (`sat 23:00-01:00`).
- Protected accounts are always `root` and `bastion`, plus the tenant's list
  (break-glass accounts). The policy engine (WP-18) will refuse automated
  actions against them.

Every change is written to the audit log (`server.context_changed`,
`settings.changed`), and no-op changes are not logged.

## Decisions

- Lookups use sorted range arrays with binary search. IPv6 is keyed by its
  /64, which is as precise as geo data gets, so a full country table stays at a
  few MB in memory.
- "Local" addresses are listed explicitly (RFC 1918, CGNAT, loopback,
  link-local, ULA, multicast). Python's `is_global` would also exclude the
  RFC 5737 documentation ranges used by tests and the eval dataset.
- Enrichment is a snapshot taken when the alert is raised: the user's usual
  addresses exclude the alert's own events (`before = first_seen`), so the
  attack does not count as normal behaviour.
- The store reads `ENRICH_DATA_DIR` directly instead of through the full
  settings. That way the receiver, the worker and tools never fail just because
  enrichment data is absent.
