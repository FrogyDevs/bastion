# R04 SSH login from a new network

- **Code:** `backend/app/detect/rules/r04_new_source.py`
- **MITRE ATT&CK:** T1078 Valid Accounts
- **Severity:** low; medium for `root`
- **Events:** successful `ssh_login` (30-day lookback, all servers of the tenant)

For each user, the networks of their successful logins over `history_days`
(30) are known. A login from a network not seen before is reported, once per
user and network. Later logins from that network grow the same alert. Networks
are `/prefix_v4` (24) and `/prefix_v6` (64), so dynamic addresses within one
provider range are not "new". Users with fewer than `min_history_logins` (3)
earlier logins are skipped. `ignore_src` and `ignore_users` (default `bastion`)
are never reported.

Country and ASN comparison is added with offline enrichment in WP-15.

## Country (WP-15)
With offline geo data installed ([enrichment.md](../enrichment.md)), a new
network in a country the user has never logged in from (within the history)
is **medium** and the title says "in a new country (XX)". Without geo data, or
with `new_country: false`, the rule behaves as before. A user whose history has
no country yet is not judged by country.

## Known limitations

- Benign: admins travelling or behind changing VPN exit addresses (add the VPN
  ranges to `ignore_src`), and new ISPs or mobile tethering.
- History is limited to 30 days and to logins Bastion has seen, so the first
  logins after enrollment build history rather than alert.
