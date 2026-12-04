<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Onboarding\Blueprint;
use GlpiPlugin\Onboarding\HrWebhookReceiver;
use GlpiPlugin\Onboarding\N8nProvisioner;

$t = new TestRunner();

// --- 1. SSRF URL guard tests ---
$publicDns = static fn(string $host): array => ['93.184.216.34'];

// Valid HTTPS public URL passes.
N8nProvisioner::validateWebhookUrl('https://n8n.example.org/webhook/onboarding', false, $publicDns);
$t->assertTrue(true, 'Valid HTTPS public webhook URL accepted');

// Forbidden schemes blocked.
foreach (['file:///etc/passwd', 'gopher://127.0.0.1:6379/_INFO', 'ftp://example.org/hook', 'php://filter/resource=x'] as $badUrl) {
    $t->assertThrows(
        InvalidArgumentException::class,
        static fn() => N8nProvisioner::validateWebhookUrl($badUrl, false, $publicDns),
        "Disallowed scheme blocked: {$badUrl}"
    );
}

// Private, loopback, and cloud metadata IPs blocked by default.
foreach ([
    'https://127.0.0.1/hook',
    'https://10.0.0.5/hook',
    'https://172.16.10.2/hook',
    'https://192.168.1.10/hook',
    'https://169.254.169.254/latest/meta-data/',
    'https://100.64.0.1/hook',
    'http://n8n.example.org/hook',
] as $ssrfUrl) {
    $t->assertThrows(
        InvalidArgumentException::class,
        static fn() => N8nProvisioner::validateWebhookUrl($ssrfUrl, false, $publicDns),
        "SSRF/TLS guard blocked: {$ssrfUrl}"
    );
}

// Local dev mode allows loopback, but STILL blocks cloud metadata 169.254.169.254!
N8nProvisioner::validateWebhookUrl('http://127.0.0.1:5678/webhook/test', true);
$t->assertTrue(true, 'Local dev mode permits loopback HTTP URL');

$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => N8nProvisioner::validateWebhookUrl('http://169.254.169.254/latest/meta-data/', true),
    'Even in local dev mode, cloud metadata IP must remain blocked'
);

// --- 2. n8n allowlist, HMAC signing & idempotency key tests ---
$capturedHeaders = [];
$capturedBody = '';
$provisioner = new N8nProvisioner(
    webhookUrl: 'https://n8n.example.org/webhook/glpi',
    hmacSecret: 's3cr3t-n8n-key',
    allowLocalDev: false,
    timeoutSeconds: 10,
    httpTransport: static function (string $url, array $headers, string $body, int $timeout) use (&$capturedHeaders, &$capturedBody): array {
        $capturedHeaders = $headers;
        $capturedBody = $body;
        return ['ok' => true, 'status_code' => 200, 'body' => '{"status":"queued"}'];
    },
    dnsResolver: $publicDns
);

$res = $provisioner->trigger('ARR-2026-01', 'ad-account-create', 'create_ad_user', ['email' => 'new@example.org'], 1765000000);
$t->assertTrue($res['ok'] === true, 'Allowlisted action create_ad_user succeeds');
$t->assertSame('ARR-2026-01:ad-account-create', $res['idempotency_key'], 'Idempotency key formatted as case_id:step_id');
$expectedSig = N8nProvisioner::sign('s3cr3t-n8n-key', 1765000000, 'ARR-2026-01:ad-account-create', $capturedBody);
$t->assertSame($expectedSig, $capturedHeaders['X-GLPI-Onboarding-Signature'], 'HMAC-SHA256 signature matches exact wire body');

$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => $provisioner->trigger('ARR-2026-01', 'evil-step', 'delete_domain_controller', ['email' => 'x@example.org']),
    'Disallowed n8n action rejected'
);

$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => $provisioner->trigger('ARR-2026-01', 'ad-account-create', 'create_ad_user', ['password' => 'leaked123']),
    'n8n provisioner refuses payloads containing plaintext password'
);

// --- 3. Inbound HRIS webhook tests (Workday, Lucca, BambooHR, replay & signature) ---
$hrSecret = 'hr-webhook-shared-secret';
$receiver = new HrWebhookReceiver($hrSecret, 300);
$now = 1765001000;

// Workday hire payload
$workdayBody = json_encode([
    'event_id'       => 'WD-1001',
    'event_type'     => 'hire',
    'effective_date' => '2026-08-15',
    'worker'         => [
        'worker_id'       => 'W-42',
        'legal_name'      => 'Claire Moreau',
        'work_email'      => 'claire.moreau@example.org',
        'business_title'  => 'Software Engineer',
        'supervisory_org' => 'Engineering',
        'worker_type'     => 'permanent',
        'manager_email'   => 'lead@example.org',
    ],
], JSON_THROW_ON_ERROR);

$wdSig = HrWebhookReceiver::computeSignature($hrSecret, $now - 10, $workdayBody);
$wdEvent = $receiver->handle($workdayBody, $wdSig, $now - 10, 'workday', $now);
$t->assertSame(Blueprint::TYPE_ARRIVAL, $wdEvent['case_type'], 'Workday hire normalized to arrival');
$t->assertSame('Claire Moreau', $wdEvent['full_name'], 'Workday worker name normalized');

// Replay of same event_id rejected
$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => $receiver->handle($workdayBody, $wdSig, $now - 10, 'workday', $now),
    'Duplicate HR webhook event_id must be rejected as replay'
);

// Stale timestamp (>300s) rejected
$staleTs = $now - 301;
$staleSig = HrWebhookReceiver::computeSignature($hrSecret, $staleTs, $workdayBody);
$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => $receiver->handle($workdayBody, $staleSig, $staleTs, 'workday', $now),
    'Stale HR webhook timestamp (>300s) rejected'
);

// Invalid signature rejected
$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => $receiver->handle($workdayBody, 'sha256=deadbeef', $now, 'workday', $now),
    'Invalid HR webhook signature rejected'
);

// Lucca departure payload
$luccaBody = json_encode([
    'id'            => 'LUCCA-2002',
    'action'        => 'contract.ended',
    'effectiveDate' => '2026-09-30',
    'urgent'        => true,
    'collaborator'  => [
        'employeeNumber' => 'L-99',
        'firstName'      => 'Jean',
        'lastName'       => 'Dupont',
        'mail'           => 'jean.dupont@example.org',
        'jobTitle'       => 'Account Manager',
        'department'     => 'Sales',
    ],
], JSON_THROW_ON_ERROR);
$luccaSig = HrWebhookReceiver::computeSignature($hrSecret, $now, $luccaBody);
$luccaEvent = $receiver->handle($luccaBody, $luccaSig, $now, 'lucca', $now);
$t->assertSame(Blueprint::TYPE_DEPARTURE, $luccaEvent['case_type'], 'Lucca contract.ended normalized to departure');
$t->assertTrue($luccaEvent['emergency'] === true, 'Lucca urgent flag preserved');

// BambooHR mobility payload
$bambooBody = json_encode([
    'webhook_id'     => 'BAMBOO-3003',
    'trigger'        => 'employee.transferred',
    'effective_date' => '2026-10-01',
    'employee'       => [
        'id'           => 'B-12',
        'displayName'  => 'Nadia Karim',
        'workEmail'    => 'nadia.karim@example.org',
        'jobTitle'     => 'Security Architect',
        'department'   => 'Security',
    ],
], JSON_THROW_ON_ERROR);
$bambooSig = HrWebhookReceiver::computeSignature($hrSecret, $now, $bambooBody);
$bambooEvent = $receiver->handle($bambooBody, $bambooSig, $now, 'bamboohr', $now);
$t->assertSame(Blueprint::TYPE_MOBILITY, $bambooEvent['case_type'], 'BambooHR transferred normalized to mobility');

$t->finish('webhooks_test');
