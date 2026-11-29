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
