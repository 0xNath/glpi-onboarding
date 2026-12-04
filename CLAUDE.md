# CLAUDE.md — Project Rulebook for `glpi-onboarding`

## Scope
`glpi-onboarding` is a GLPI 11 & 12 plugin (`plugin/`, key `onboarding`, namespace `GlpiPlugin\Onboarding`) that orchestrates HR arrivals, departures, and internal mobility lifecycles with declarative blueprints, approval gates, zero-plaintext credential handoff, and signed n8n/HRIS webhooks.

## Non-Negotiable Rules
1. **GLPI 11 & 12 Runtime Safety**:
   - Guard `Hooks::CSRF_COMPLIANT` with `defined(Hooks::class . '::CSRF_COMPLIANT')`.
   - Never redeclare `$rightname` on `CommonDBTM` / `CommonGLPI` subclasses.
   - Guard `Session::checkCSRF()` / `Session::getNewCSRFToken()` cleanly on GLPI 12.
   - Register secrets in `Hooks::SECURED_CONFIGS`.
2. **Security Invariants**:
   - **Zero-plaintext passwords**: any payload containing `password`, `initial_password`, `raw_password`, etc. must be rejected.
   - **SSRF guard**: outbound n8n URLs require HTTPS and public routable IPs by default; loopback is allowed only when `n8n_allow_local_dev` is enabled; cloud metadata (`169.254.0.0/16`) and non-HTTP(S) schemes are always blocked.
   - **Signed webhooks**: HMAC-SHA256 + anti-replay timestamp window + idempotency key (`case_id:step_id`) for outbound n8n; constant-time `hash_equals` + 300s replay window + event-id deduplication for inbound HRIS webhooks.
   - **Strict CSP**: `script-src 'self'`, `style-src 'self'`, zero inline `<script>` / `<style>` / `on*=` attributes.
3. **Fail-Open Ecosystem**:
   - `glpi-vault`, `glpi-approvalflow`, `glpi-runbooks`, `glpi-realtime`, and `glpi-siem-bridge` are optional. Missing or throwing companion plugins must never break case creation or task execution.
4. **Verification**:
   - Every change must pass `php -l` across `plugin/`, `node --check plugin/public/js/onboarding.js`, and all tests in `plugin/tests/*_test.php`.
   - Pin all GitHub Actions in `.github/workflows/` to full commit SHAs.
