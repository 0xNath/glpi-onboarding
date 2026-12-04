<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — Inbound HRIS Webhook HTTP Endpoint
 * -------------------------------------------------------------------------
 *
 * @copyright Copyright (C) 2026 0xNath
 * @license   GPL-3.0-or-later https://www.gnu.org/licenses/gpl-3.0.html
 * -------------------------------------------------------------------------
 */

declare(strict_types=1);

use GlpiPlugin\Onboarding\BlueprintRegistry;
use GlpiPlugin\Onboarding\Config;
use GlpiPlugin\Onboarding\EcosystemBridge;
use GlpiPlugin\Onboarding\HrWebhookReceiver;
use GlpiPlugin\Onboarding\LifecycleEngine;

$glpiIncludes = dirname(__DIR__, 3) . '/inc/includes.php';
if (is_file($glpiIncludes)) {
    define('GLPI_KEEP_CSRF_TOKEN', true);
    include $glpiIncludes;
}

header('Content-Type: application/json; charset=utf-8');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    return;
}

$cfg = Config::getAll();
$secret = (string) ($cfg['hr_webhook_secret'] ?? '');
if ($secret === '') {
    http_response_code(503);
    echo json_encode(['error' => 'HR webhook secret is not configured']);
    return;
}

$rawBody = file_get_contents('php://input');
if (!is_string($rawBody) || $rawBody === '') {
    http_response_code(400);
    echo json_encode(['error' => 'Empty request body']);
    return;
}

$signature = (string) ($_SERVER['HTTP_X_GLPI_ONBOARDING_SIGNATURE'] ?? '');
$timestamp = (int) ($_SERVER['HTTP_X_GLPI_ONBOARDING_TIMESTAMP'] ?? 0);
$source = (string) ($_SERVER['HTTP_X_GLPI_ONBOARDING_SOURCE'] ?? 'generic');

try {
    $receiver = new HrWebhookReceiver($secret, (int) ($cfg['hr_replay_window_sec'] ?? 300));
    $event = $receiver->handle($rawBody, $signature, $timestamp, $source);

    $registry = new BlueprintRegistry();
    $blueprint = $registry->resolveForContext(
        caseType: (string) $event['case_type'],
        jobRole: (string) $event['job_role'],
        department: (string) $event['department'],
        contractType: (string) $event['contract_type'],
        entityId: (int) ($cfg['default_entity_id'] ?? 0)
    );

    if ($blueprint === null) {
        http_response_code(422);
        echo json_encode(['error' => 'No matching lifecycle blueprint found']);
        return;
    }

    $engine = new LifecycleEngine($registry, new EcosystemBridge());
    $case = $engine->createCase(
        blueprint: $blueprint,
        subject: $event,
        effectiveDate: new \DateTimeImmutable((string) $event['effective_date']),
        options: [
            'emergency' => !empty($event['emergency']),
            'actor'     => 'hr-webhook:' . $event['source'],
        ]
    );

    http_response_code(201);
    echo json_encode([
        'ok'       => true,
        'case_id'  => $case->id,
        'status'   => $case->status,
        'event_id' => $event['event_id'],
    ]);
} catch (\InvalidArgumentException $e) {
    http_response_code(400);
    echo json_encode(['error' => $e->getMessage()]);
} catch (\Throwable $e) {
    http_response_code(500);
    echo json_encode(['error' => 'Internal onboarding webhook error']);
}
