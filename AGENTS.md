# glpi-onboarding — Notes for Coding Agents

HR Arrivals, Departures & Internal Mobility Lifecycle Orchestrator plugin for GLPI 11 and 12 (`plugin/`, key `onboarding`, namespace `GlpiPlugin\Onboarding`).

Read `CLAUDE.md` in full before modifying code.

## Key Runtime & Security Invariants

- **GLPI 11 & 12 compatibility**:
  - Never reference `Glpi\Plugin\Hooks::CSRF_COMPLIANT` unguarded (removed in GLPI 12). Guard with `if (defined(Hooks::class . '::CSRF_COMPLIANT'))`.
  - Never redeclare `$rightname` on `CommonDBTM` or `CommonGLPI` subclasses; override `canView()` / `canCreate()` instead.
  - Guard `Session::checkCSRF()` / `Session::getNewCSRFToken()` cleanly via `Config::verifyCsrf()` / `Config::getCsrfToken()`.
  - Register webhook secrets (`n8n_hmac_secret`, `hr_webhook_secret`) in `Hooks::SECURED_CONFIGS`.
- **Zero-plaintext credentials**: never store, log, or email raw passwords. Delegate initial credential delivery to `glpi-vault` (burn-after-reading) with fail-open fallback warning.
- **Strict CSP & Tabler UI**: zero inline `<script>`, zero inline `<style>`, zero inline `on*=` handlers. Use native GLPI Tabler classes (`--tblr-*`, `card`, `btn`, `badge`, `table`, `ti ti-*`).
- **Verification**: run `php -l` on all PHP files, `node --check plugin/public/js/onboarding.js`, and all `plugin/tests/*_test.php`.
