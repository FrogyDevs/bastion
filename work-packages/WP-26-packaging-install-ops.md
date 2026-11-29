# WP-26 Packaging, install guide, backup and upgrade
Milestone: M6 · Depends on: WP-25 · Size: M

## Goal
A non-expert IT person can install, back up, upgrade and recover the product.

## Deliverables
- Production Compose file, HTTPS via reverse proxy (Caddy or Traefik) with documented certificate options
- Install guide (target: under 1 hour), including enrolling the first Debian/Ubuntu server, with screenshots
- Backup and restore scripts and a tested restore procedure
- Upgrade path with migrations and rollback notes; versioned releases
- Operations guide: logs, health, common errors, uninstall/data deletion
- Hardware sizing doc (no-GPU baseline)

## Acceptance criteria
- A person who did not build it installs it from the guide on a clean VM
- Restore from backup tested end to end
- Upgrade from version N to N+1 tested

## Out of scope
Appliance image, managed hosting.
