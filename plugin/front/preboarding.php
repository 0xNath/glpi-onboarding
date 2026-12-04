<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — HMAC-Signed Pre-Boarding Self-Service Checklist
 * -------------------------------------------------------------------------
 *
 * Public (pre-Day-1) endpoint for incoming hires who do not yet have a GLPI account.
 * Registered on GLPI 11/12 Firewall via Firewall::STRATEGY_NO_CHECK in setup.php.
 * Protected by stateless HMAC-SHA256 signed tokens with strict expiry & zero secrets exposed.
 *
 * @copyright Copyright (C) 2026 0xNath
 * @license   GPL-3.0-or-later https://www.gnu.org/licenses/gpl-3.0.html
 * -------------------------------------------------------------------------
 */

declare(strict_types=1);

use GlpiPlugin\Onboarding\Config;
use GlpiPlugin\Onboarding\EcosystemBridge;
use GlpiPlugin\Onboarding\PreboardingToken;

$glpiIncludes = dirname(__DIR__, 3) . '/inc/includes.php';
if (is_file($glpiIncludes)) {
    if (!defined('GLPI_KEEP_CSRF_TOKEN')) {
        define('GLPI_KEEP_CSRF_TOKEN', true);
    }
    include $glpiIncludes;
}

header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'");
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');

$e = static fn(string $v): string => htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

global $CFG_GLPI;
$rootDoc = is_array($CFG_GLPI ?? null) && isset($CFG_GLPI['root_doc'])
    ? rtrim((string) $CFG_GLPI['root_doc'], '/')
    : '';
$faviconHref = $rootDoc !== '' ? $rootDoc . '/pics/favicon.ico' : '../../../pics/favicon.ico';

$cfg = Config::getAll();
$secret = trim((string) ($cfg['preboarding_hmac_secret'] ?? ''));

$token = trim((string) ($_POST['token'] ?? $_GET['token'] ?? ''));
$claims = null;
$errorMessage = null;
$confirmedSubmission = null;

if ($secret === '') {
    http_response_code(503);
    $errorMessage = 'Pre-boarding self-service is not configured yet. Please contact HR or IT Service Desk.';
} elseif ($token === '') {
    http_response_code(400);
    $errorMessage = 'Missing pre-boarding link token. Please use the signed link provided in your welcome email.';
} else {
    try {
        $claims = PreboardingToken::verify($token, $secret);
    } catch (\InvalidArgumentException $ex) {
        http_response_code(403);
        $errorMessage = 'This pre-boarding link is invalid or has expired. Please request a fresh link from HR.';
    }
}

$formValues = [
    'preferred_display_name' => (string) ($claims['meta']['full_name'] ?? ''),
    'shipping_address'       => '',
    'keyboard_layout'        => 'AZERTY',
    'equipment_choice'       => 'laptop-linux',
];

if ($claims !== null && ($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    $formValues = [
        'preferred_display_name' => trim((string) ($_POST['preferred_display_name'] ?? '')),
        'shipping_address'       => trim((string) ($_POST['shipping_address'] ?? '')),
        'keyboard_layout'        => strtoupper(trim((string) ($_POST['keyboard_layout'] ?? 'AZERTY'))),
        'equipment_choice'       => strtolower(trim((string) ($_POST['equipment_choice'] ?? 'laptop-linux'))),
    ];

    try {
        $confirmedSubmission = PreboardingToken::validateSubmission($formValues);

        $bridge = new EcosystemBridge();
        $bridge->emitSiemEvent(
            eventType: 'onboarding.preboarding.confirmed',
            caseId: (string) $claims['case_id'],
            actor: (string) $claims['email'],
            severity: 'info',
            context: [
                'keyboard_layout'  => $confirmedSubmission['keyboard_layout'],
                'equipment_choice' => $confirmedSubmission['equipment_choice'],
                'preferred_name'   => $confirmedSubmission['preferred_display_name'],
            ]
        );
    } catch (\InvalidArgumentException $ex) {
        http_response_code(422);
        $errorMessage = $ex->getMessage();
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Pre-Boarding Checklist — GLPI HR Onboarding</title>
    <link rel="icon" href="<?= $e($faviconHref) ?>">
    <link rel="stylesheet" href="../public/css/onboarding.css">
</head>
<body class="onboarding-preboarding-body">
    <main class="onboarding-preboarding-shell">
        <div class="card onboarding-preboarding-card">
            <div class="card-header">
                <div class="page-pretitle">GLPI HR Lifecycle Onboarding</div>
                <h1 class="card-title">Pre-Boarding Self-Service Checklist</h1>
            </div>
            <div class="card-body">
                <?php if ($errorMessage !== null): ?>
                    <div class="alert alert-danger" role="alert">
                        <?= $e($errorMessage) ?>
                    </div>
                <?php endif; ?>

                <?php if ($claims !== null && $confirmedSubmission !== null): ?>
                    <div class="alert alert-success" role="status">
                        Your pre-boarding preferences have been recorded for case
                        <strong><?= $e((string) $claims['case_id']) ?></strong>.
                    </div>
                    <dl class="onboarding-summary-list">
                        <dt>Preferred Display Name</dt>
                        <dd><?= $e($confirmedSubmission['preferred_display_name']) ?></dd>
                        <dt>Keyboard Layout</dt>
                        <dd><?= $e($confirmedSubmission['keyboard_layout']) ?></dd>
                        <dt>Equipment Choice</dt>
                        <dd><?= $e($confirmedSubmission['equipment_choice']) ?></dd>
                        <dt>Shipping Address</dt>
                        <dd><?= $e($confirmedSubmission['shipping_address']) ?></dd>
                    </dl>
                    <p class="text-secondary small">
                        Zero-plaintext policy: initial login credentials will be delivered separately on Day -1 via a one-time burn-after-reading link.
                    </p>
                <?php elseif ($claims !== null): ?>
                    <p class="text-secondary">
                        Welcome! Please confirm your workstation preferences before Day 1 for case
                        <strong><?= $e((string) $claims['case_id']) ?></strong>
                        (<?= $e((string) $claims['email']) ?>).
                    </p>

                    <form method="post" action="" class="onboarding-preboarding-form">
                        <input type="hidden" name="token" value="<?= $e($token) ?>">

                        <div class="mb-3">
                            <label class="form-label required" for="preboarding-display-name">Preferred Display Name</label>
                            <input type="text"
                                   class="form-control"
                                   id="preboarding-display-name"
                                   name="preferred_display_name"
                                   minlength="2"
                                   maxlength="120"
                                   required
                                   value="<?= $e($formValues['preferred_display_name']) ?>">
                        </div>

                        <div class="mb-3">
                            <label class="form-label required" for="preboarding-keyboard">Keyboard Layout</label>
                            <select class="form-select" id="preboarding-keyboard" name="keyboard_layout" required>
                                <?php foreach (PreboardingToken::ALLOWED_KEYBOARD_LAYOUTS as $layout): ?>
                                    <option value="<?= $e($layout) ?>" <?= $formValues['keyboard_layout'] === $layout ? 'selected' : '' ?>>
                                        <?= $e($layout) ?>
                                    </option>
                                <?php endforeach; ?>
                            </select>
                        </div>

                        <div class="mb-3">
                            <label class="form-label required" for="preboarding-equipment">Equipment Choice</label>
                            <select class="form-select" id="preboarding-equipment" name="equipment_choice" required>
                                <?php foreach (PreboardingToken::ALLOWED_EQUIPMENT_CHOICES as $equip): ?>
                                    <option value="<?= $e($equip) ?>" <?= $formValues['equipment_choice'] === $equip ? 'selected' : '' ?>>
                                        <?= $e($equip) ?>
                                    </option>
                                <?php endforeach; ?>
                            </select>
                        </div>

                        <div class="mb-3">
                            <label class="form-label required" for="preboarding-address">Equipment Shipping Address</label>
                            <textarea class="form-control"
                                      id="preboarding-address"
                                      name="shipping_address"
                                      rows="3"
                                      minlength="5"
                                      maxlength="500"
                                      required
                                      placeholder="Street, postal code, city, country"><?= $e($formValues['shipping_address']) ?></textarea>
                        </div>

                        <button type="submit" class="btn btn-primary w-100">
                            Confirm Pre-Boarding Preferences
                        </button>
                    </form>
                <?php endif; ?>
            </div>
        </div>
    </main>
</body>
</html>
