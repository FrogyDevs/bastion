# WP-10 Rules A: sign-in attacks
Milestone: M2 · Depends on: WP-09 · Size: M

## Goal
Detect the most common account takeover patterns from sign-in data.

## Rules
1. Impossible travel / anomalous location
2. Sign-in from new country or device shortly after MFA change
3. MFA fatigue (many prompts, then success)
4. Password spray / brute force
5. Legacy authentication use

## Deliverables
Per rule: implementation, MITRE mapping, config thresholds with sane defaults, unit tests with true-positive and benign samples, short doc in `/docs/rules/`.

## Acceptance criteria
- Each rule has at least 3 positive and 3 benign test cases
- Known benign cases (VPN changes, travel with notice) documented as known limitations
- Rules run through the engine from WP-09 with no engine changes

## Out of scope
IP reputation/geo enrichment (WP-15); use only data present in events here.
