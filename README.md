# glpi-onboarding

[![CI](https://github.com/0xNath/glpi-onboarding/actions/workflows/ci.yml/badge.svg)](https://github.com/0xNath/glpi-onboarding/actions/workflows/ci.yml)
[![GLPI 11 | 12](https://img.shields.io/badge/GLPI-11%20%7C%2012-0052cc)](https://glpi-project.org/)
[![PHP >= 8.2](https://img.shields.io/badge/PHP-%3E%3D%208.2-777bb4)](https://www.php.net/)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPLv3%2B-blue.svg)](LICENSE)

**HR Arrivals, Departures & Internal Mobility Lifecycle Orchestrator plugin for GLPI 11 & 12.**

`glpi-onboarding` turns HR lifecycle events (hires, offboardings, internal role transfers) into deterministic, auditable IT & HR workflows inside GLPI — integrating natively with `glpi-approvalflow`, `glpi-runbooks`, `glpi-vault`, `glpi-realtime`, `glpi-siem-bridge`, and signed n8n provisioning pipelines (AD / Entra ID / M365 / SaaS licenses / CMDB).

## Highlights

- **Declarative Role & Department Blueprints**: Define hardware kits (laptop, dock, headset, badge), M365/SaaS license bundles, AD/Entra security groups, required approvals, and target offset milestones (`D-14` procurement, `D-7` account creation, `D-1` vault credential delivery, `D+0` welcome/revocation, `D+30` probation check or mailbox archive).
- **Lifecycle Case Engine**: Tracks cases (`draft`, `awaiting_approval`, `in_progress`, `completed`, `cancelled`), per-task states (`pending`, `blocked_approval`, `running`, `done`, `failed`, `skipped`), SLA countdowns, overdue asset returns, and automatic GLPI Ticket/Change sub-task plans.
- **Zero-Plaintext Credential Policy**: Never stores, logs, or emails raw initial passwords. Delegates initial secret delivery to `glpi-vault` (burn-after-reading link) with a fail-open out-of-band warning when `glpi-vault` is absent.
- **Strict Approval Gates**: Privileged AD groups, high-privilege licenses, and emergency offboardings block provisioning steps until required manager / IT Security / HR approvals are granted via `glpi-approvalflow` (or local sign-off fallback).
- **Signed n8n & HRIS Webhooks**:
  - Outbound n8n triggers with strict action allowlist (`create_ad_user`, `assign_licenses`, `disable_ad_user`, `revoke_sessions`, `transfer_groups`, `reclaim_licenses`), HMAC-SHA256 signatures, idempotency keys (`case_id:step_id`), anti-replay timestamps, and SSRF URL protection.
  - Inbound HRIS webhook receiver (Workday, Lucca, BambooHR, generic JSON) with constant-time HMAC verification, 300s replay window, and event-id deduplication.
- **Departure Asset Return & SaaS License Reclamation (`OffboardingReclaimer`)**: Tracks every assigned laptop, phone, YubiKey, badge, and paid M365/SaaS license per departing employee, computes overdue return days, auto-escalates unreturned or high-security hardware to managers or IT Security, calculates reclaimed monthly/annual savings (€/$), and dispatches signed `reclaim_licenses` n8n actions strictly after `effective_date` and all required approvals.
- **Quarterly Role-Drift & Access Recertification (`AccessRecertifier`)**: Compares current AD/Entra groups and licenses against the employee's target role `Blueprint` (especially after internal `mobility` transfers) to flag privilege creep and generate quarterly manager recertification campaign checklists.
- **HMAC-Signed Pre-Boarding Self-Service (`PreboardingToken`, `front/preboarding.php`)**: Stateless HMAC-SHA256 expiring links (`hash_equals`) allowing incoming hires before Day 1 (without a GLPI account) to confirm preferred display name, keyboard layout (`AZERTY`/`QWERTY`/`QWERTZ`/`BEPO`), equipment choice, and shipping address — registered cleanly on the GLPI 12 Firewall with strict CSP and zero secrets exposed.
- **Compliance CSV Exporter (`CsvExporter`)**: Exports onboarding/offboarding SLA & revocation evidence directly from `front/cases.php?export=csv` with OWASP CSV formula-injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`) and zero plaintext passwords.
- **Native GLPI 11 & 12 Tabler UI**: Built with `--tblr-*` variables, Tabler cards/badges/tables/icons (`ti ti-*`), and strict CSP (`script-src 'self'`, `style-src 'self'`, zero inline scripts or styles).

## Screenshots

Captured directly from a live GLPI 12.0.2 instance:

### HR & IT Lifecycle Portal
![HR Lifecycle Onboarding Portal](docs/img/cases-portal.png)

### HMAC-Signed Pre-Boarding Self-Service Portal
![Pre-Boarding Self-Service Checklist](docs/img/preboarding-portal.png)

### Webhook & Ecosystem Configuration
![HR Onboarding Configuration](docs/img/config.png)

## Installation

1. Copy the `plugin/` directory to your GLPI installation as `plugins/onboarding`.
2. In GLPI, go to **Setup > Plugins**, install and enable **HR Lifecycle Onboarding**.
3. Open **Setup > Plugins > HR Lifecycle Onboarding** (`front/config.form.php`) to configure:
   - Outbound n8n webhook URL and `n8n_hmac_secret` (encrypted at rest via `Hooks::SECURED_CONFIGS`)
   - Inbound HRIS `hr_webhook_secret` and replay window (default `300` seconds)
   - Pre-boarding self-service `preboarding_hmac_secret` (encrypted at rest via `Hooks::SECURED_CONFIGS`)
4. Access the HR & IT Portal under **Tools > HR Onboarding** (`front/cases.php`) and export compliance CSVs via **Export Compliance CSV** (`front/cases.php?export=csv`).

## Local Verification

```bash
find plugin -name '*.php' -print0 | xargs -0 -n1 php -l
node --check plugin/public/js/onboarding.js
for t in plugin/tests/*_test.php; do php "$t"; done
```

## Documentation

- [Architecture](docs/architecture.md)
- [Security Model](docs/security.md)
- [Ecosystem & Webhook Integrations](docs/integrations.md)
- [Roadmap](docs/roadmap.md)

## License

Released under the [GNU General Public License v3.0 or later](LICENSE).
