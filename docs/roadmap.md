# Roadmap

## v0.1.0 (Current)
- Declarative arrival, departure, and internal mobility blueprints (`D-14`..`D+30` offsets).
- Lifecycle case orchestration engine with approval gates, zero-plaintext vault handoff, SLA countdowns, and GLPI Ticket/Change sub-task plan generation.
- Signed outbound n8n provisioner (allowlist + HMAC + idempotency + SSRF guard) and inbound HRIS webhook receiver (Workday, Lucca, BambooHR, generic JSON).
- Fail-open integrations for `glpi-vault`, `glpi-approvalflow`, `glpi-runbooks`, `glpi-realtime`, and `glpi-siem-bridge`.
- Native GLPI 11/12 Tabler UI with strict CSP and PHP 8.2/8.3/8.4 CI test suite.

## v0.2.0 (Planned)
- Full DB persistence repository (`CaseRepository`, `BlueprintRepository`) backed by GLPI `$DB` tables with migration support.
- Automated GLPI `CronTask` scheduler to trigger due offset milestones (`D-14`, `D-7`, `D-1`, `D+0`, `D+30`) and send overdue asset return reminders.
- Direct GLPI `Ticket` and `Change` creation with automatic parent-child linking and CMDB asset reservation/return tracking.

## v0.3.0 (Planned)
- Interactive visual blueprint editor in the Tabler UI with JSON import/export.
- SCIM 2.0 outbound adapter alongside n8n for direct Entra ID / Okta provisioning.
- Compliance export pack (CSV/JSON) for NIS2 and ISO-27001 access lifecycle audits.
