<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Onboarding\AccessRecertifier;
use GlpiPlugin\Onboarding\BlueprintRegistry;

$t = new TestRunner();
$registry = new BlueprintRegistry();
$recertifier = new AccessRecertifier();

$engBp = $registry->get('arrival-engineering');
$stdBp = $registry->get('arrival-standard');

// 1. Internal mobility transfer: user moved from Engineering to Standard Operations,
//    still holds privileged Engineering groups & M365-E5 / GitHub-Enterprise licenses!
$drift = $recertifier->detectDrift(
    userContext: [
        'employee_id'   => 'EMP-2024-088',
        'full_name'     => 'Sonia Benali',
        'email'         => 'sonia.benali@example.org',
        'manager_email' => 'ops.mgr@example.org',
        'department'    => 'Operations',
        'job_role'      => 'Operations Coordinator',
    ],
    targetBlueprint: $stdBp,
    currentGroups: [
        'GG-All-Employees',
        'GG-Intranet-Users',
        'GG-Engineering-Dev',
        'GG-Prod-ReadOnly-Breakglass',
    ],
    currentLicenses: [
        'M365-E3',
        'M365-E5',
        'GitHub-Enterprise',
    ],
    previousBlueprint: $engBp
);

$t->assertSame(true, $drift['has_privilege_creep'], 'Detects privilege creep after mobility transfer');
$t->assertSame(true, $drift['has_privileged_creep'], 'Flags privileged group/license creep');
$t->assertSame(AccessRecertifier::RISK_HIGH, $drift['risk_level'], 'High risk level when privileged group/license remains');
$t->assertSame(2, count($drift['excess_groups']), 'Detects 2 excess AD groups');
$t->assertSame(true, $drift['excess_groups'][0]['from_previous_role'], 'Attributes leftover group to previous blueprint');
$t->assertSame(true, $drift['excess_groups'][1]['is_privileged'], 'Identifies GG-Prod-ReadOnly-Breakglass as privileged');
$t->assertSame(2, count($drift['excess_licenses']), 'Detects 2 excess licenses (M365-E5, GitHub-Enterprise)');
$t->assertSame(1, count($drift['missing_licenses']), 'Detects 1 missing license (VPN-Standard)');
$t->assertTrue($drift['drift_score'] >= 65, 'High drift score reflects privileged creep');

// 2. Clean user matching target blueprint has zero drift.
$cleanDrift = $recertifier->detectDrift(
    userContext: [
        'employee_id'   => 'EMP-2026-010',
        'full_name'     => 'Claire Moreau',
        'email'         => 'claire.moreau@example.org',
        'manager_email' => 'ops.mgr@example.org',
    ],
    targetBlueprint: $stdBp,
    currentGroups: ['GG-All-Employees', 'GG-Intranet-Users'],
    currentLicenses: ['M365-E3', 'VPN-Standard']
);

$t->assertSame(false, $cleanDrift['has_privilege_creep'], 'Aligned user has no privilege creep');
$t->assertSame(AccessRecertifier::RISK_NONE, $cleanDrift['risk_level'], 'Aligned user has risk_level=none');
$t->assertSame(0, $cleanDrift['drift_score'], 'Aligned user has drift_score=0');

// 3. Quarterly manager recertification campaign generation.
$campaign = $recertifier->generateCampaign(
    quarter: '2026-Q3',
    driftReports: [$drift, $cleanDrift],
    now: new DateTimeImmutable('2026-07-01'),
    dueDays: 14
);

$t->assertSame('RECERT-2026-Q3', $campaign['campaign_id'], 'Campaign ID formatted as RECERT-YYYY-QN');
$t->assertSame('2026-07-15', $campaign['due_date'], 'Campaign due date is +14 days');
$t->assertSame(2, $campaign['summary']['total_users'], 'Summary counts all evaluated users');
$t->assertSame(1, $campaign['summary']['users_with_drift'], 'Summary counts 1 user with drift');
$t->assertSame(1, $campaign['summary']['high_risk_users'], 'Summary counts 1 high-risk user');
$t->assertSame(4, $campaign['summary']['total_checklist_items'], 'Generates 4 checklist items (2 groups + 2 licenses)');
$t->assertSame(1, $campaign['summary']['managers_notified'], 'Groups checklist by manager_email');
$t->assertTrue(isset($campaign['manager_checklists']['ops.mgr@example.org']), 'Manager checklist keyed by ops.mgr@example.org');
$t->assertSame('revoke', $campaign['manager_checklists']['ops.mgr@example.org']['items'][0]['recommended_action'], 'Default recommendation is revoke');

// 4. Rejects invalid quarter format and plaintext password in user context.
$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => $recertifier->generateCampaign('Q5-2026', [$drift]),
    'Rejects invalid quarter label'
);
$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => $recertifier->detectDrift(
        ['full_name' => 'Bad User', 'email' => 'bad@example.org', 'password' => 'nope'],
        $stdBp,
        [],
        []
    ),
    'AccessRecertifier enforces zero-plaintext password invariant'
);

$t->finish('access_recertifier_test');
