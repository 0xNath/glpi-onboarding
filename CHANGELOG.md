# Changelog

All notable changes to `glpi-onboarding` will be documented in this file.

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
