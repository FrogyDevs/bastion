# WP-10 Rules A: authentication attacks
Milestone: M2 · Depends on: WP-09 · Size: M

## Goal
Detect the most common ways attackers get into Linux servers through SSH.

## Rules
1. SSH brute force / password spray (many failures from one IP, or one IP across many users or servers)
2. Successful login after repeated failures from the same source
3. Root login over SSH, or login by a disabled/system account
4. Login from a new source IP or country for a user (anomalous source)

## Deliverables
Per rule: implementation, MITRE mapping, config thresholds with sane defaults, unit tests with true-positive and benign samples, short doc in `/docs/rules/`.

## Acceptance criteria
- Each rule has at least 3 positive and 3 benign test cases
- Known benign cases (monitoring probes, admins behind changing VPN IPs, configuration-management logins) documented as known limitations
- Rules run through the engine from WP-09 with no engine changes

## Out of scope
IP reputation/geo enrichment (WP-15); rule 4 uses only IP history here and gains country data in WP-15.

## Decisions (2026-11-29)
- Deviation from "no engine changes": rules 3 and 4 read 30 days of successful logins. One small generic addition lets a rule declare the `outcomes` it reads, so a flood of failures can't crowd them out. In the same commit the engine now keeps the newest events when over the limit. Separate commit `feat(detect): rules can filter by outcome`.
- R01 counts max(failed, invalid-user) per address and window, so one attempt isn't counted twice.
- R02 orders by (time, id) so failures in the same second as the success count.
- R03 knows disabled accounts from lock/delete events within 30 days; reports only logins of the last 24 h.
- R04 compares networks (/24, /64), needs 3 earlier logins, reports once per user and network.
- Known benign cases per rule in docs/rules/.
