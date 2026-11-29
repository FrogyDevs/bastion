# WP-15 Offline enrichment
Milestone: M3 · Depends on: WP-13 · Size: S

## Goal
Add context to incidents without sending customer data to external services.

## Deliverables
- IP geolocation via a local database (e.g. MaxMind GeoLite2 or similar; check license terms)
- Local lists: known hosting/VPN/Tor ranges, with an update script
- Server context: role (web, mail, db…), criticality, maintenance windows, known admin source IPs
- User context: sudo/admin membership, usual source IPs and countries, protected-account flag (root, break-glass, `bastion`)
- Enrichment attached to alerts/incidents as structured fields
- Rules from WP-10 can optionally use enrichment (small, tested change)

## Acceptance criteria
- No outbound network calls at runtime for enrichment
- Missing databases degrade gracefully with a warning
- License and update process documented

## Out of scope
Any cloud threat-intel API.

## Decisions (2026-11-29)
- Geo: DB-IP Lite (country + ASN, CSV, CC BY 4.0, no account, redistribution allowed with attribution) instead of MaxMind GeoLite2 (license key, EULA limits redistribution). The UI must show "IP Geolocation by DB-IP".
- Lists: Tor bulk exit list (public) plus operator lists in `deploy/enrichment-lists/`. No free hosting/VPN source of good quality; left to the operator.
- Network is used only by `scripts/update-enrichment.sh` (operator-run, public datasets only). `enrich import` validates local files and swaps the data directory atomically; the worker reloads within 5 min. A test forbids sockets during lookups, loading and import.
- Enrichment runs in the worker between detection and grouping. It is a snapshot per alert (user history excludes the alert's own events). Grown alerts are enriched again, and incidents carry the merge. Events get `src_country`/`src_asn` at normalization.
- Rule change: R04 is medium when the new network is also in a new country (`new_country`, default on, inert without geo data).
- Protected accounts: always root and bastion, plus the tenant setting `protected_accounts`. These are for WP-18's policy engine.
- Server context (role, criticality, weekly UTC maintenance windows, admin networks) is stored on the server and set via `server context`; changes are audited.
