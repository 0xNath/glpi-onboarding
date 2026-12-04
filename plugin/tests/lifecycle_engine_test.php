<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Onboarding\BlueprintRegistry;
use GlpiPlugin\Onboarding\EcosystemBridge;
use GlpiPlugin\Onboarding\LifecycleCase;
use GlpiPlugin\Onboarding\LifecycleEngine;
use GlpiPlugin\Onboarding\N8nProvisioner;

$t = new TestRunner();
$registry = new BlueprintRegistry();
$dispatched = [];

$provisioner = new N8nProvisioner(
    webhookUrl: 'https://n8n.example.org/webhook/onboarding',
    hmacSecret: 'test-n8n-secret-2026',
    allowLocalDev: false,
    timeoutSeconds: 5,
    httpTransport: static function (string $url, array $headers, string $body, int $timeout) use (&$dispatched): array {
        $dispatched[] = ['url' => $url, 'headers' => $headers, 'body' => $body];
        return ['ok' => true, 'status_code' => 200, 'body' => '{"accepted":true}'];
    },
    dnsResolver: static fn(string $host): array => ['93.184.216.34']
);

$bridge = new EcosystemBridge([
    'vault' => static fn(string $caseId, string $stepId, array $subject): array => [
        'vault_ref'   => 'VAULT-' . $caseId . '-' . $stepId,
        'handoff_url' => 'https://glpi.example.org/plugins/vault/front/burn.php?ref=opaque123',
    ],
    'approvalflow' => static fn(string $caseId, $bp, array $roles): array => [
        'approval_ref' => 'APF-' . $caseId,
        'roles'        => $roles,
    ],
]);

$engine = new LifecycleEngine($registry, $bridge);

// 1. Zero-plaintext password invariant: reject raw password in subject or extra payload.
$t->assertThrows(
    InvalidArgumentException::class,
    static function () use ($engine, $registry): void {
        $engine->createCase(
            $registry->get('arrival-standard'),
            [
                'full_name'        => 'Alice Martin',
                'email'            => 'alice@example.org',
                'initial_password' => 'SuperSecret123!',
            ],
            new DateTimeImmutable('2026-07-01')
        );
    },
    'createCase must reject plaintext initial_password in subject'
);

// 2. Privileged engineering arrival starts in awaiting_approval and blocks provisioning tasks.
$engCase = $engine->createCase(
    $registry->get('arrival-engineering'),
    [
        'employee_id'   => 'EMP-900',
        'full_name'     => 'Bob Bernard',
        'email'         => 'bob@example.org',
        'department'    => 'Engineering',
        'job_role'      => 'Software Engineer',
        'manager_email' => 'eng.mgr@example.org',
    ],
    new DateTimeImmutable('2026-07-15'),
    ['case_id' => 'ARR-TEST-001', 'actor' => 'hr-admin']
);

$t->assertSame(LifecycleCase::STATUS_AWAITING_APPROVAL, $engCase->status, 'Privileged case awaits approval');
$t->assertSame('approvalflow', $engCase->approvalMode, 'Uses glpi-approvalflow when active');
$t->assertSame(LifecycleCase::TASK_BLOCKED_APPROVAL, $engCase->getTask('ad-account-create')['status'], 'AD creation blocked until approved');

// Attempting to execute blocked task throws RuntimeException.
$t->assertThrows(
    RuntimeException::class,
    static function () use ($engine, $engCase, $provisioner): void {
        $engine->executeTask($engCase, 'ad-account-create', $provisioner);
    },
    'Approval gate must block execution of ad-account-create before approvals are complete'
);

// Partial approval (manager only) keeps case in awaiting_approval.
$engine->approveCase($engCase, 'eng.mgr@example.org', 'manager', 'Approved by manager');
$t->assertSame(LifecycleCase::STATUS_AWAITING_APPROVAL, $engCase->status, 'Partial approval still awaits it_security');

// Final approval (it_security) transitions case to in_progress and unblocks tasks.
$engine->approveCase($engCase, 'ciso@example.org', 'it_security', 'Approved by SecOps');
$t->assertSame(LifecycleCase::STATUS_IN_PROGRESS, $engCase->status, 'All approvals granted -> in_progress');
$t->assertSame(LifecycleCase::TASK_PENDING, $engCase->getTask('ad-account-create')['status'], 'AD task unblocked');

// Execute all tasks including vault handoff and n8n actions -> auto-completes case.
foreach ($engCase->tasks as $task) {
    $res = $engine->executeTask($engCase, $task['step_id'], $provisioner, 'it-operator');
    $t->assertSame(LifecycleCase::TASK_DONE, $res['status'], 'Task ' . $task['step_id'] . ' completed');
    if ($task['step_id'] === 'vault-credentials') {
        $t->assertSame('VAULT-ARR-TEST-001-vault-credentials', $res['vault_ref'], 'Vault opaque ref returned');
        $t->assertTrue(!isset($res['password']) && !isset($res['initial_password']), 'Zero plaintext password in vault result');
    }
}

$t->assertSame(LifecycleCase::STATUS_COMPLETED, $engCase->status, 'Case auto-transitions to completed when all tasks done');
$t->assertSame(100, $engCase->completionPercent(), 'Completion percent is 100');
$t->assertSame(2, count($dispatched), 'Two n8n actions dispatched (create_ad_user, assign_licenses)');

// 3. Emergency offboarding adds HR + IT Security approval gate & computes overdue asset returns.
$depCase = $engine->createCase(
    $registry->get('departure-standard'),
    [
        'employee_id' => 'EMP-777',
        'full_name'   => 'Eve Offboard',
        'email'       => 'eve@example.org',
    ],
    new DateTimeImmutable('2026-07-01'),
    ['case_id' => 'DEP-EMG-001', 'emergency' => true]
);
$t->assertTrue(in_array('hr', $depCase->requiredApprovalRoles, true), 'Emergency departure requires HR approval');
$t->assertTrue(in_array('it_security', $depCase->requiredApprovalRoles, true), 'Emergency departure requires IT Security approval');

$sla = $engine->computeSlaSummary($depCase, new DateTimeImmutable('2026-07-05'));
$t->assertTrue($sla['sla_breached'] === true, 'Past-due departure marks SLA breached');
$t->assertSame(1, $sla['overdue_asset_returns'], 'Overdue hardware return counted in KPI');

// 4. GLPI Ticket/Change plan generation.
$plan = $engine->buildGlpiTicketPlan($depCase);
$t->assertSame(count($depCase->tasks), count($plan), 'Ticket/Change plan covers every task');
$t->assertSame('Change', $plan[0]['itemtype'], 'Revocation step maps to GLPI Change');
$t->assertSame('DEP-EMG-001:' . $plan[0]['step_id'], $plan[0]['idempotency_key'], 'Plan carries deterministic idempotency key');

// 5. Draft -> cancel transition skips remaining tasks.
$draftCase = $engine->createCase(
    $registry->get('arrival-standard'),
    ['full_name' => 'Draft User', 'email' => 'draft@example.org'],
    new DateTimeImmutable('2026-08-01'),
    ['draft' => true]
);
$t->assertSame(LifecycleCase::STATUS_DRAFT, $draftCase->status, 'Draft option keeps case in draft');
$engine->cancelCase($draftCase, 'hr-admin', 'Offer withdrawn');
$t->assertSame(LifecycleCase::STATUS_CANCELLED, $draftCase->status, 'Case cancelled cleanly');
$t->assertSame(LifecycleCase::TASK_SKIPPED, $draftCase->tasks[0]['status'], 'Pending tasks marked skipped on cancel');

$t->finish('lifecycle_engine_test');
