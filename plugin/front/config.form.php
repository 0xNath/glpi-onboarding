<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — Plugin Configuration Page (Tabler / Strict CSP)
 * -------------------------------------------------------------------------
 *
 * @copyright Copyright (C) 2026 0xNath
 * @license   GPL-3.0-or-later https://www.gnu.org/licenses/gpl-3.0.html
 * -------------------------------------------------------------------------
 */

declare(strict_types=1);

use GlpiPlugin\Onboarding\Config;
use GlpiPlugin\Onboarding\EcosystemBridge;
use GlpiPlugin\Onboarding\N8nProvisioner;
use GlpiPlugin\Onboarding\OnboardingMenu;

$glpiIncludes = dirname(__DIR__, 3) . '/inc/includes.php';
if (is_file($glpiIncludes)) {
    include $glpiIncludes;
}

if (class_exists(\Session::class) && method_exists(\Session::class, 'checkRight')) {
    \Session::checkRight('config', UPDATE);
}

$message = null;
$messageType = 'success';

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    Config::verifyCsrf($_POST);
    try {
        $url = trim((string) ($_POST['n8n_webhook_url'] ?? ''));
        $allowLocal = !empty($_POST['n8n_allow_local_dev']);
        if ($url !== '') {
            N8nProvisioner::validateWebhookUrl($url, $allowLocal);
        }
        Config::save($_POST);
        $message = 'Configuration saved successfully.';
    } catch (\Throwable $e) {
        $messageType = 'danger';
        $message = $e->getMessage();
    }
}

$cfg = Config::getAll();
$bridge = new EcosystemBridge();
$ecosystem = $bridge->getStatusSummary();
$csrfToken = Config::getCsrfToken();

if (class_exists(\Html::class) && method_exists(\Html::class, 'header')) {
    \Html::header('HR Onboarding Configuration', $_SERVER['PHP_SELF'] ?? '', 'config', 'plugins');
}

$e = static fn(string $v): string => htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
?>
<div class="container-xl onboarding-config py-3">
    <div class="page-header mb-3">
        <div class="row align-items-center">
            <div class="col">
                <div class="page-pretitle">glpi-onboarding</div>
                <h2 class="page-title">
                    <i class="ti ti-settings me-2" aria-hidden="true"></i>
                    Webhook &amp; Ecosystem Configuration
                </h2>
            </div>
            <div class="col-auto">
                <a href="cases.php" class="btn btn-outline-primary">
                    <i class="ti ti-arrow-left me-1" aria-hidden="true"></i>
                    Back to Portal
                </a>
            </div>
        </div>
    </div>

    <?php if ($message !== null): ?>
        <div class="alert alert-<?= $e($messageType) ?>" role="alert">
            <?= $e($message) ?>
        </div>
    <?php endif; ?>

    <div class="row row-cards">
        <div class="col-lg-8">
            <form method="post" action="" class="card">
                <div class="card-header">
                    <h3 class="card-title">Signed n8n &amp; HRIS Webhook Settings</h3>
                </div>
                <div class="card-body">
                    <?php if ($csrfToken !== ''): ?>
                        <input type="hidden" name="_glpi_csrf_token" value="<?= $e($csrfToken) ?>">
                    <?php endif; ?>

                    <div class="mb-3">
                        <label class="form-label" for="n8n-webhook-url">n8n Provisioning Webhook URL</label>
                        <input type="url"
                               class="form-control"
                               id="n8n-webhook-url"
                               name="n8n_webhook_url"
                               value="<?= $e((string) $cfg['n8n_webhook_url']) ?>"
                               placeholder="https://n8n.example.org/webhook/glpi-onboarding">
                        <div class="form-hint">
                            HTTPS required. SSRF guard blocks private/loopback/metadata IPs unless local dev mode is enabled.
                        </div>
                    </div>

                    <div class="mb-3">
                        <label class="form-label" for="n8n-hmac-secret">n8n HMAC-SHA256 Secret (secured at rest)</label>
                        <input type="password"
                               class="form-control"
                               id="n8n-hmac-secret"
                               name="n8n_hmac_secret"
                               autocomplete="new-password"
                               placeholder="<?= $cfg['n8n_hmac_secret'] !== '' ? 'Configured (leave blank to keep current)' : 'Enter shared HMAC secret' ?>">
                    </div>

                    <div class="mb-3">
                        <label class="form-label" for="hr-webhook-secret">Inbound HRIS Webhook Secret (secured at rest)</label>
                        <input type="password"
                               class="form-control"
                               id="hr-webhook-secret"
                               name="hr_webhook_secret"
                               autocomplete="new-password"
                               placeholder="<?= $cfg['hr_webhook_secret'] !== '' ? 'Configured (leave blank to keep current)' : 'Enter HRIS HMAC secret' ?>">
                    </div>

                    <div class="mb-3">
                        <label class="form-label" for="preboarding-hmac-secret">Pre-Boarding Self-Service HMAC Secret (secured at rest)</label>
                        <input type="password"
                               class="form-control"
                               id="preboarding-hmac-secret"
                               name="preboarding_hmac_secret"
                               autocomplete="new-password"
                               placeholder="<?= $cfg['preboarding_hmac_secret'] !== '' ? 'Configured (leave blank to keep current)' : 'Enter pre-boarding HMAC secret' ?>">
                        <div class="form-hint">
                            Used to sign and verify stateless pre-Day-1 checklist links (<code>front/preboarding.php</code>).
                        </div>
                    </div>

                    <div class="row g-3 mb-3">
                        <div class="col-md-6">
                            <label class="form-label" for="hr-replay-window">HRIS Replay Window (seconds)</label>
                            <input type="number"
                                   class="form-control"
                                   id="hr-replay-window"
                                   name="hr_replay_window_sec"
                                   min="30"
                                   max="900"
                                   value="<?= (int) $cfg['hr_replay_window_sec'] ?>">
                        </div>
                        <div class="col-md-6">
                            <label class="form-label" for="n8n-timeout">n8n HTTP Timeout (seconds)</label>
                            <input type="number"
                                   class="form-control"
                                   id="n8n-timeout"
                                   name="n8n_timeout_seconds"
                                   min="2"
                                   max="60"
                                   value="<?= (int) $cfg['n8n_timeout_seconds'] ?>">
                        </div>
                    </div>

                    <div class="mb-3">
                        <label class="form-check">
                            <input type="checkbox"
                                   class="form-check-input"
                                   name="n8n_allow_local_dev"
                                   value="1"
                                   <?= !empty($cfg['n8n_allow_local_dev']) ? 'checked' : '' ?>>
                            <span class="form-check-label">Allow loopback n8n webhook URLs for local development</span>
                        </label>
                    </div>
                </div>
                <div class="card-footer text-end">
                    <button type="submit" class="btn btn-primary">
                        <i class="ti ti-device-floppy me-1" aria-hidden="true"></i>
                        Save Settings
                    </button>
                </div>
            </form>
        </div>

        <div class="col-lg-4">
            <div class="card mb-3">
                <div class="card-header">
                    <h3 class="card-title">Ecosystem Integrations (Fail-Open)</h3>
                </div>
                <div class="list-group list-group-flush">
                    <?php foreach ($ecosystem as $pluginName => $active): ?>
                        <div class="list-group-item d-flex align-items-center justify-content-between">
                            <span><?= $e($pluginName) ?></span>
                            <span class="badge <?= $active ? 'bg-green-lt' : 'bg-secondary-lt' ?>">
                                <?= $active ? 'Active' : 'Fail-open fallback' ?>
                            </span>
                        </div>
                    <?php endforeach; ?>
                </div>
            </div>

            <div class="card">
                <div class="card-header">
                    <h3 class="card-title">n8n Action Allowlist</h3>
                </div>
                <div class="card-body">
                    <ul class="list-unstyled mb-0">
                        <?php foreach (N8nProvisioner::ALLOWED_ACTIONS as $action): ?>
                            <li class="mb-1">
                                <span class="badge bg-azure-lt"><?= $e($action) ?></span>
                            </li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            </div>
        </div>
    </div>
</div>
<?php
if (class_exists(\Html::class) && method_exists(\Html::class, 'footer')) {
    \Html::footer();
}
