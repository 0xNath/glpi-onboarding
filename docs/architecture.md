# Architecture

`glpi-onboarding` is structured around clean, testable PHP 8.2+ domain services under `GlpiPlugin\Onboarding` (`plugin/src/`) paired with thin GLPI 11/12 Tabler UI controllers (`plugin/front/`) and strict-CSP assets (`plugin/public/`).

## Component Overview

```text
HRIS (Workday / Lucca / BambooHR) ──(HMAC-SHA256)──► HrWebhookReceiver
                                                            │
HR / IT Portal (front/cases.php) ──────────────────────────►▼
                                                   BlueprintRegistry
                                                            │
                                                            ▼
                                                     LifecycleEngine ◄──► LifecycleCase
                                                      │     │     │
                     ┌────────────────────────────────┘     │     └────────────────────────────┐
                     ▼                                      ▼                                  ▼
             EcosystemBridge                         N8nProvisioner                    GLPI Ticket / Change
  (glpi-vault, glpi-approvalflow,               (allowlist + HMAC + SSRF             Sub-task Generation Plan
   glpi-runbooks, glpi-realtime,                  guard + idempotency key)
   glpi-siem-bridge — all fail-open)
```

## Core Modules

- **`Blueprint` & `BlueprintRegistry`**: Declarative templates mapping `(case_type, job_role, department, contract_type, entity_id)` to hardware kits, M365/SaaS license bundles, AD/Entra security groups, required approval roles, and relative day offsets (`D-14`..`D+30`).
- **`LifecycleCase` & `LifecycleEngine`**: Manages case state (`draft` → `awaiting_approval` → `in_progress` → `completed` / `cancelled`), enforces approval gates on privileged steps, enforces the zero-plaintext credential invariant, calculates SLA countdowns & overdue asset returns, and produces deterministic GLPI Ticket/Change sub-task plans.
- **`N8nProvisioner`**: Outbound signed webhook client with strict action allowlist, `case_id:step_id` idempotency keys, anti-replay timestamps, and SSRF URL validation.
- **`HrWebhookReceiver`**: Inbound HRIS webhook authenticator, anti-replay verifier, event deduplicator, and payload normalizer.
- **`EcosystemBridge`**: Fail-open adapter layer that integrates with companion GLPI plugins when active and degrades safely with explicit warnings when absent.
- **`Config` & `OnboardingMenu`**: GLPI 11 & 12 runtime compatibility layer (guarded `Hooks::CSRF_COMPLIANT`, `Hooks::SECURED_CONFIGS`, guarded CSRF helpers, no `$rightname` redeclaration).
