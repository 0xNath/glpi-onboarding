# Security Model

`glpi-onboarding` handles sensitive HR and identity lifecycle transitions (account creation, privileged group grants, immediate session revocation). Its security architecture enforces defense-in-depth invariants in code and tests.

## 1. Zero-Plaintext Credential Policy

- `LifecycleCase::assertNoPlaintextSecrets()` recursively inspects subjects, task updates, outbound n8n payloads, vault responses, and SIEM audit contexts.
- Any payload containing raw password keys (`password`, `initial_password`, `raw_password`, `cleartext_password`, `plaintext_password`, `temp_password`, `passwd`, `secret_password`) is rejected immediately with `InvalidArgumentException`.
- Initial credential handoff (`requires_vault: true`) is delegated exclusively to `glpi-vault` (burn-after-reading opaque reference). If `glpi-vault` is absent, the engine emits a fail-open warning instructing out-of-band delivery — never generating or emailing plaintext passwords.

## 2. Approval Gates & Separation of Duties

- Blueprints containing privileged AD groups (`privileged: true`) or high-privilege licenses (`high_privilege: true`) automatically enforce `it_security` and/or `manager` approval gates.
- Emergency departures automatically require `hr` and `it_security` approvals.
- Provisioning tasks remain `blocked_approval` and cannot be executed until every required role approves.

## 3. Outbound n8n SSRF & Allowlist Controls

- **Strict action allowlist**: only `create_ad_user`, `assign_licenses`, `disable_ad_user`, `revoke_sessions`, and `transfer_groups` may be dispatched.
- **SSRF guard (`N8nProvisioner::validateWebhookUrl`)**:
  - Forbids non-HTTP(S) schemes (`file://`, `gopher://`, `ftp://`, `php://`, `data://`, etc.).
  - Requires `https://` in production; `http://` is only permitted for loopback when `n8n_allow_local_dev` is explicitly enabled.
  - Blocks RFC1918 private networks (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), loopback (`127/8`, `::1`), and cloud metadata / link-local ranges (`169.254/16`, `fe80::/10`). Cloud metadata IPs remain blocked even in local dev mode.
- **Signed requests**: every call carries `X-GLPI-Onboarding-Timestamp`, `X-GLPI-Onboarding-Idempotency-Key` (`case_id:step_id`), and `X-GLPI-Onboarding-Signature: sha256=<hmac>`.

## 4. Inbound HRIS Webhook Security

- Constant-time HMAC-SHA256 verification (`hash_equals`) over `"{timestamp}.{raw_body}"`.
- Configurable anti-replay timestamp window (default `300` seconds).
- Event ID deduplication to reject replayed deliveries within the window.
- Strict schema validation (valid ISO date, email, allowed `case_type`).

## 5. Secrets at Rest & Strict CSP

- `n8n_hmac_secret` and `hr_webhook_secret` are registered via `Hooks::SECURED_CONFIGS` so GLPI encrypts them at rest and never echoes them back in configuration forms.
- All UI pages (`front/*.php`) enforce strict CSP (`script-src 'self'`, `style-src 'self'`, zero inline `<script>`, zero inline `<style>`, zero inline `on*=` attributes).
