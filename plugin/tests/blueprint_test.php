<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Onboarding\Blueprint;
use GlpiPlugin\Onboarding\BlueprintRegistry;

$t = new TestRunner();
$registry = new BlueprintRegistry();

// 1. Built-in blueprints exist for arrival, departure, mobility.
$t->assertTrue($registry->get('arrival-standard') !== null, 'arrival-standard blueprint loaded');
$t->assertTrue($registry->get('arrival-engineering') !== null, 'arrival-engineering blueprint loaded');
$t->assertTrue($registry->get('departure-standard') !== null, 'departure-standard blueprint loaded');
$t->assertTrue($registry->get('mobility-internal') !== null, 'mobility-internal blueprint loaded');

// 2. Context resolution picks most specific blueprint.
$engBp = $registry->resolveForContext(Blueprint::TYPE_ARRIVAL, 'Software Engineer', 'Engineering', 'permanent');
$t->assertSame('arrival-engineering', $engBp?->id, 'Software Engineer in Engineering resolves to arrival-engineering');

$genericBp = $registry->resolveForContext(Blueprint::TYPE_ARRIVAL, 'Accountant', 'Finance', 'permanent');
$t->assertSame('arrival-standard', $genericBp?->id, 'Unmatched role falls back to arrival-standard');

// 3. Date offset calculation for arrival (D-14, D-7, D-5, D-1, D+0, D+30).
$effectiveDate = new DateTimeImmutable('2026-06-15');
$arrivalTasks = $registry->expandTasks($registry->get('arrival-standard'), $effectiveDate);
$byStep = [];
foreach ($arrivalTasks as $task) {
    $byStep[$task['step_id']] = $task;
}

$t->assertSame('2026-06-01', $byStep['hw-procurement']['due_date'], 'D-14 hardware procurement due 2026-06-01');
$t->assertSame('D-14', $byStep['hw-procurement']['offset_label'], 'D-14 label');
$t->assertSame('2026-06-08', $byStep['ad-account-create']['due_date'], 'D-7 AD account creation due 2026-06-08');
$t->assertSame('2026-06-14', $byStep['vault-credentials']['due_date'], 'D-1 vault credential handoff due 2026-06-14');
$t->assertTrue($byStep['vault-credentials']['requires_vault'] === true, 'D-1 step requires glpi-vault');
$t->assertSame('2026-06-15', $byStep['day0-welcome']['due_date'], 'D+0 welcome checklist due 2026-06-15');
$t->assertSame('2026-07-15', $byStep['probation-check']['due_date'], 'D+30 probation check due 2026-07-15');

// 4. Date offset calculation for departure (D+0 revocation/return, D+30 mailbox archive).
$depTasks = $registry->expandTasks($registry->get('departure-standard'), new DateTimeImmutable('2026-09-01'));
$depByStep = [];
foreach ($depTasks as $task) {
    $depByStep[$task['step_id']] = $task;
}
$t->assertSame('2026-09-01', $depByStep['revoke-sessions']['due_date'], 'D+0 session revocation due on departure date');
$t->assertSame('2026-09-01', $depByStep['asset-return']['due_date'], 'D+0 asset return due on departure date');
$t->assertSame('2026-10-01', $depByStep['mailbox-archive']['due_date'], 'D+30 mailbox archive due 30 days after departure');

// 5. Date offset calculation for mobility (D-7 review, D+0 transfer, D+14 SoD audit).
$mobTasks = $registry->expandTasks($registry->get('mobility-internal'), new DateTimeImmutable('2026-10-10'));
$mobByStep = [];
foreach ($mobTasks as $task) {
    $mobByStep[$task['step_id']] = $task;
}
$t->assertSame('2026-10-03', $mobByStep['access-delta-review']['due_date'], 'D-7 access delta review due 2026-10-03');
$t->assertSame('2026-10-10', $mobByStep['transfer-groups']['due_date'], 'D+0 transfer groups due 2026-10-10');
$t->assertSame('2026-10-24', $mobByStep['post-transfer-audit']['due_date'], 'D+14 SoD audit due 2026-10-24');

// 6. Custom JSON blueprint registration & disallowed n8n action rejection.
$customJson = json_encode([
    'id'                 => 'arrival-finance-vip',
    'name'               => 'Finance Controller Arrival',
    'case_type'          => 'arrival',
    'job_role'           => 'Controller',
    'department'         => 'Finance',
    'contract_type'      => 'permanent',
    'required_approvals' => ['manager', 'dpo'],
    'tasks'              => [
        ['step_id' => 'erp-access', 'title' => 'Provision ERP read-only', 'offset_days' => -3, 'n8n_action' => 'assign_licenses'],
    ],
], JSON_THROW_ON_ERROR);
$customBp = $registry->registerFromJson($customJson);
$t->assertSame('arrival-finance-vip', $customBp->id, 'Custom JSON blueprint registered');

$t->assertThrows(
    InvalidArgumentException::class,
    static function () use ($registry): void {
        $registry->registerFromJson(json_encode([
            'id'        => 'bad-bp',
            'name'      => 'Bad Blueprint',
            'case_type' => 'arrival',
            'tasks'     => [
                ['step_id' => 'evil', 'title' => 'Run arbitrary shell', 'offset_days' => 0, 'n8n_action' => 'exec_shell'],
            ],
        ], JSON_THROW_ON_ERROR));
    },
    'Blueprint with disallowed n8n_action must be rejected'
);

$t->finish('blueprint_test');
