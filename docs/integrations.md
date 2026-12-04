# Ecosystem & Webhook Integrations

## Fail-Open GLPI Ecosystem Plugins

Every companion plugin integration in `EcosystemBridge` is **fail-open**: if a companion plugin is not installed, disabled, or throws a runtime error, `glpi-onboarding` continues operating safely and records a clear warning.

| Companion Plugin | Role in Lifecycle | Fail-Open Fallback |
| --- | --- | --- |
| `glpi-vault` | Generates burn-after-reading one-time credential handoff link (`D-1`) | Records warning for manual out-of-band handoff (zero plaintext stored) |
| `glpi-approvalflow` | Executes multi-stage approval DAG (`manager`, `it_security`, `hr`, `dpo`) | Falls back to local manager/IT sign-off mode (`local_fallback`) |
| `glpi-runbooks` | Attaches role-specific operational checklist to the case | Skips attachment and records informational warning |
| `glpi-realtime` | Pushes live case creation, approval, and task progress events to UI | No-op (portal works with standard page refresh) |
| `glpi-siem-bridge` | Exports NIS2 / ISO-27001 audit events on account creation/revocation | Events remain recorded in the local audit trail |

## Inbound HRIS Webhook (`front/webhook.php`)

Send `POST /plugins/onboarding/front/webhook.php` with headers:

- `Content-Type: application/json`
- `X-GLPI-Onboarding-Source: workday | lucca | bamboohr | generic`
- `X-GLPI-Onboarding-Timestamp: <unix_epoch_seconds>`
- `X-GLPI-Onboarding-Signature: sha256=<HMAC-SHA256(hr_webhook_secret, "{timestamp}.{raw_body}")>`

## Outbound n8n Webhook (`N8nProvisioner`)

Each provisioning step sends a signed JSON envelope:

- `X-GLPI-Onboarding-Action: create_ad_user | assign_licenses | disable_ad_user | revoke_sessions | transfer_groups`
- `X-GLPI-Onboarding-Idempotency-Key: <case_id>:<step_id>`
- `X-GLPI-Onboarding-Timestamp: <unix_epoch_seconds>`
- `X-GLPI-Onboarding-Signature: sha256=<HMAC-SHA256(n8n_hmac_secret, "{timestamp}.{idempotency_key}.{body}")>`
