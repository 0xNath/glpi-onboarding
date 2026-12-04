# Changelog

All notable changes to `glpi-onboarding` will be documented in this file.

## [0.2.0] - 2026-12-04

### Added
- **Departure Asset Return & SaaS License Reclamation Tracker** (`OffboardingReclaimer`): tracks assigned hardware (laptop, phone, YubiKey, badge) and paid SaaS/M365 licenses per departing employee, computes overdue return days, auto-escalates unreturned/high-security assets to managers or IT Security, calculates reclaimed monthly/annual savings, and dispatches signed `reclaim_licenses` n8n actions strictly after `effective_date` and required approvals.
- **Quarterly Role-Drift & Access Recertification Engine** (`AccessRecertifier`): compares current AD/Entra groups and licenses against the employee's target role `Blueprint` (including post-mobility transfer comparison against a previous role blueprint) to detect privilege creep and generate quarterly manager recertification campaign checklists.
- **HMAC-Signed Pre-Boarding Self-Service Checklist** (`PreboardingToken`, `front/preboarding.php`): stateless HMAC-SHA256 expiring links (`hash_equals`) enabling incoming hires before Day 1 (without a GLPI account) to confirm shipping address, keyboard layout (`AZERTY`/`QWERTY`/`QWERTZ`/`BEPO`), equipment choice, and preferred display name. Registered on GLPI 12 `Firewall::addPluginStrategyForLegacyScripts` with `STRATEGY_NO_CHECK`, strict CSP headers, and `preboarding_hmac_secret` stored in `Hooks::SECURED_CONFIGS`.
- **HR/IT Compliance CSV Exporter** (`CsvExporter`, linked from `front/cases.php?export=csv`): exports onboarding/offboarding SLA & revocation evidence and SIEM audit logs with OWASP CSV formula-injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`) and zero plaintext passwords.
- Added `'reclaim_licenses'` to `N8nProvisioner::ALLOWED_ACTIONS`.
- Unit test suites: `offboarding_reclaimer_test.php`, `access_recertifier_test.php`, `preboarding_token_test.php`, and `csv_exporter_test.php`, plus expanded `glpi12_bootstrap_test.php` Firewall and `SECURED_CONFIGS` checks.

## [0.1.0] - 2026-12-04

### Added
- GLPI 11 & 12 compatible plugin bootstrap (`plugin/setup.php`, `plugin/hook.php`, `plugin/composer.json`) with guarded `Hooks::CSRF_COMPLIANT`, `Hooks::SECURED_CONFIGS` for webhook secrets, and fail-open PSR-4 autoloading.
- Declarative Role & Department Blueprints (`Blueprint`, `BlueprintRegistry`) with built-in templates for standard/engineering arrivals, departures, and internal mobility, plus `D-14`..`D+30` milestone date expansion.
- Lifecycle Case Engine (`LifecycleCase`, `LifecycleEngine`) with approval gates, zero-plaintext credential invariant, SLA countdown / overdue asset return tracking, and GLPI Ticket/Change sub-task plan generation.
- Outbound signed n8n provisioning adapter (`N8nProvisioner`) with strict action allowlist, HMAC-SHA256 signing, `case_id:step_id` idempotency keys, and SSRF URL guard.
- Inbound HRIS webhook receiver (`HrWebhookReceiver`, `front/webhook.php`) supporting Workday, Lucca, BambooHR, and generic JSON with constant-time HMAC verification and 300s anti-replay window.
- Fail-open ecosystem bridge (`EcosystemBridge`) for `glpi-vault`, `glpi-approvalflow`, `glpi-runbooks`, `glpi-realtime`, and `glpi-siem-bridge`.
- Native GLPI Tabler Portal dashboard (`front/cases.php`), configuration page (`front/config.form.php`), stylesheet (`public/css/onboarding.css`), and strict-CSP JavaScript (`public/js/onboarding.js`).
- Unit test suite covering GLPI 12 bootstrap regression, blueprints, lifecycle engine, webhooks/SSRF, and fail-open ecosystem integrations.
