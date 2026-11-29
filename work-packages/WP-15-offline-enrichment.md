# WP-15 Offline enrichment
Milestone: M3 · Depends on: WP-13 · Size: S

## Goal
Add context to incidents without sending customer data to external services.

## Deliverables
- IP geolocation via a local database (e.g. MaxMind GeoLite2 or similar; check license terms)
- Local lists: known hosting/VPN/Tor ranges, with an update script
- Server context: role (web, mail, db…), criticality, maintenance windows, known admin source IPs
- User context: sudo/admin membership, usual source IPs and countries, protected-account flag (root, break-glass, `kmusoc`)
- Enrichment attached to alerts/incidents as structured fields
- Rules from WP-10 can optionally use enrichment (small, tested change)

## Acceptance criteria
- No outbound network calls at runtime for enrichment
- Missing databases degrade gracefully with a warning
- License and update process documented

## Out of scope
Any cloud threat-intel API.
