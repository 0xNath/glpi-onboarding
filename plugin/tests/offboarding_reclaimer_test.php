<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Onboarding\BlueprintRegistry;
use GlpiPlugin\Onboarding\EcosystemBridge;
use GlpiPlugin\Onboarding\LifecycleEngine;
use GlpiPlugin\Onboarding\N8nProvisioner;
use GlpiPlugin\Onboarding\OffboardingReclaimer;

$t = new TestRunner();
$registry = new BlueprintRegistry();
$bridge = new EcosystemBridge();
$engine = new LifecycleEngine($registry, $bridge);
$reclaimer = new OffboardingReclaimer();

$depCase = $engine->createCase(
    $registry->get('departure-standard'),
    [
        'employee_id'   => 'EMP-OFF-101',
        'full_name'     => 'Marc Lefevre',
        'email'         => 'marc.lefevre@example.org',
        'department'    => 'Operations',
        'job_role'      => 'Site Technician',
        'manager_email' => 'ops.mgr@example.org',
    ],
    new DateTimeImmutable('2026-07-10'),
    ['case_id' => 'DEP-2026-REC01']
);

$assets = [
    ['asset_tag' => 'LAP-001', 'type' => 'laptop', 'name' => 'ThinkPad X1', 'status' => 'pending'],
    ['asset_tag' => 'PHN-002', 'type' => 'phone', 'name' => 'iPhone 15', 'status' => 'returned', 'returned_at' => '2026-07-10'],
    ['asset_tag' => 'YBK-003', 'type' => 'yubikey', 'name' => 'YubiKey 5C', 'status' => 'pending'],
    ['asset_tag' => 'BDG-004', 'type' => 'badge', 'name' => 'HQ Access Badge', 'status' => 'lost'],
];

$licenses = [
    ['sku' => 'M365-E5', 'vendor' => 'Microsoft', 'monthly_cost' => 54.0, 'status' => 'assigned'],
    ['sku' => 'GitHub-Enterprise', 'vendor' => 'GitHub', 'monthly_cost' => 21.0, 'status' => 'assigned'],
    ['sku' => 'Slack-Pro', 'vendor' => 'Slack', 'monthly_cost' => 8.5, 'status' => 'reclaimed', 'reclaimed_at' => '2026-07-11'],
];

// 1. Evaluate 3 days after effective_date (2026-07-13), BEFORE manager approval.
$report = $reclaimer->evaluate($depCase, $assets, $licenses, new DateTimeImmutable('2026-07-13'), 'EUR');

$t->assertSame(4, $report['asset_summary']['total'], 'Tracks all 4 assigned hardware assets');
$t->assertSame(1, $report['asset_summary']['returned'], 'Counts 1 returned asset');
$t->assertSame(3, $report['asset_summary']['unreturned'], 'Counts 3 unreturned assets');
$t->assertSame(3, $report['asset_summary']['overdue'], 'Counts 3 overdue unreturned assets');
$t->assertSame(1, $report['asset_summary']['manager_escalations'], 'Laptop overdue 3 days escalates to manager');
$t->assertSame(2, $report['asset_summary']['security_escalations'], 'Unreturned YubiKey + lost badge escalate to security');
$t->assertSame(3, $report['assets'][0]['overdue_days'], 'Laptop overdue days computed accurately (3)');
$t->assertSame(0, $report['assets'][1]['overdue_days'], 'Returned phone has 0 overdue days');

// Savings calculation.
$t->assertSame(8.5, $report['savings']['reclaimed_monthly'], 'Reclaimed monthly savings = 8.50 EUR');
$t->assertSame(102.0, $report['savings']['reclaimed_annual'], 'Reclaimed annual savings = 102.00 EUR');
$t->assertSame(75.0, $report['savings']['pending_monthly'], 'Pending monthly savings = 75.00 EUR');
$t->assertSame(900.0, $report['savings']['pending_annual'], 'Pending annual savings = 900.00 EUR');
$t->assertSame(83.5, $report['savings']['total_monthly'], 'Total monthly savings = 83.50 EUR');
$t->assertSame(1002.0, $report['savings']['total_annual'], 'Total annual savings = 1002.00 EUR');

// Gate blocked because manager approval is missing.
$t->assertSame(false, $report['reclamation_gate']['eligible'], 'Reclamation gate blocked before approval');
$t->assertSame(true, $report['reclamation_gate']['after_effective_date'], 'Date is after effective_date');
$t->assertSame(false, $report['reclamation_gate']['approved'], 'Approval not yet granted');

$t->assertThrows(
    RuntimeException::class,
    static fn() => $reclaimer->buildReclamationAction($depCase, $licenses, new DateTimeImmutable('2026-07-13')),
    'buildReclamationAction refuses to generate n8n action without required approvals'
);

// 2. Grant manager approval, then test ON effective_date (2026-07-10) -> still blocked (must be strictly AFTER).
$engine->approveCase($depCase, 'ops.mgr@example.org', 'manager', 'Departure confirmed');

$t->assertThrows(
    RuntimeException::class,
    static fn() => $reclaimer->buildReclamationAction($depCase, $licenses, new DateTimeImmutable('2026-07-10')),
    'buildReclamationAction blocks reclamation on effective_date (must be strictly after)'
);

// 3. After effective_date (2026-07-11) AND approved -> signed n8n reclaim_licenses action succeeds!
$capturedHeaders = [];
$capturedBody = '';
$provisioner = new N8nProvisioner(
    webhookUrl: 'https://n8n.example.org/webhook/reclaim',
    hmacSecret: 'reclaim-secret-2026',
    allowLocalDev: false,
    timeoutSeconds: 5,
    httpTransport: static function (string $url, array $headers, string $body, int $timeout) use (&$capturedHeaders, &$capturedBody): array {
        $capturedHeaders = $headers;
        $capturedBody = $body;
        return ['ok' => true, 'status_code' => 200, 'body' => '{"reclaimed":true}'];
    },
    dnsResolver: static fn(string $host): array => ['93.184.216.34']
);

$result = $reclaimer->dispatchReclamation(
    $depCase,
    $licenses,
    $provisioner,
    new DateTimeImmutable('2026-07-11'),
    $bridge,
    'it-iam@example.org',
    'EUR',
    1765100000
);

$t->assertSame(true, $result['dispatch']['ok'], 'Signed n8n reclaim_licenses dispatch succeeds after effective_date + approval');
$t->assertSame('reclaim_licenses', $capturedHeaders['X-GLPI-Onboarding-Action'], 'Action header is reclaim_licenses');
$t->assertSame('DEP-2026-REC01:reclaim-licenses', $capturedHeaders['X-GLPI-Onboarding-Idempotency-Key'], 'Deterministic idempotency key');
$expectedSig = N8nProvisioner::sign('reclaim-secret-2026', 1765100000, 'DEP-2026-REC01:reclaim-licenses', $capturedBody);
$t->assertSame($expectedSig, $capturedHeaders['X-GLPI-Onboarding-Signature'], 'HMAC-SHA256 signature matches wire body');
$t->assertSame(['M365-E5', 'GitHub-Enterprise'], $result['action_plan']['payload']['licenses'], 'Only still-assigned SKUs queued for reclamation');

// 4. Laptop overdue >= 7 days escalates to security.
$lateReport = $reclaimer->evaluate($depCase, [['asset_tag' => 'LAP-001', 'type' => 'laptop', 'name' => 'ThinkPad', 'status' => 'pending']], [], new DateTimeImmutable('2026-07-20'));
$t->assertSame(10, $lateReport['assets'][0]['overdue_days'], 'Laptop overdue 10 days');
$t->assertSame(OffboardingReclaimer::ESCALATION_SECURITY, $lateReport['assets'][0]['escalation_level'], 'Laptop overdue >= 7 days escalates to security');

// 5. Rejects non-departure cases and plaintext passwords.
$arrCase = $engine->createCase(
    $registry->get('arrival-standard'),
    ['full_name' => 'New Hire', 'email' => 'hire@example.org'],
    new DateTimeImmutable('2026-08-01')
);
$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => $reclaimer->evaluate($arrCase, [], []),
    'OffboardingReclaimer rejects non-departure cases'
);
$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => $reclaimer->evaluate($depCase, [['asset_tag' => 'LAP-1', 'password' => 'leaked']], []),
    'OffboardingReclaimer enforces zero-plaintext password invariant'
);

$t->finish('offboarding_reclaimer_test');
