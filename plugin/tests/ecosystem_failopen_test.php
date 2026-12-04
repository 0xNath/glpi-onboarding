<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Onboarding\BlueprintRegistry;
use GlpiPlugin\Onboarding\EcosystemBridge;
use GlpiPlugin\Onboarding\LifecycleCase;
use GlpiPlugin\Onboarding\LifecycleEngine;

$t = new TestRunner();
$registry = new BlueprintRegistry();

// --- 1. Complete fail-open mode: ALL 5 companion plugins absent ---
$emptyBridge = new EcosystemBridge([
    'vault'        => null,
    'approvalflow' => null,
    'runbooks'     => null,
    'realtime'     => null,
    'siem'         => null,
]);

$status = $emptyBridge->getStatusSummary();
$t->assertSame(false, $status['glpi-vault'], 'glpi-vault reported inactive');
$t->assertSame(false, $status['glpi-approvalflow'], 'glpi-approvalflow reported inactive');
$t->assertSame(false, $status['glpi-runbooks'], 'glpi-runbooks reported inactive');
$t->assertSame(false, $status['glpi-realtime'], 'glpi-realtime reported inactive');
$t->assertSame(false, $status['glpi-siem-bridge'], 'glpi-siem-bridge reported inactive');

$engine = new LifecycleEngine($registry, $emptyBridge);
$case = $engine->createCase(
    $registry->get('arrival-engineering'),
    [
        'full_name' => 'Fail Open User',
        'email'     => 'failopen@example.org',
    ],
    new DateTimeImmutable('2026-08-01'),
    ['case_id' => 'ARR-FAILOPEN-01']
);

$t->assertSame('local_fallback', $case->approvalMode, 'Falls back to local manager/IT sign-off when glpi-approvalflow absent');
$t->assertSame(null, $case->runbookRef, 'Runbook ref null when glpi-runbooks absent');
$t->assertTrue(count($case->warnings) >= 2, 'Fail-open warnings recorded for absent approvalflow and runbooks');

// Vault handoff fails open with warning and zero plaintext password.
$vaultRes = $engine->executeTask($case, 'vault-credentials', null, 'it-operator');
$t->assertTrue(!empty($vaultRes['vault_unavailable']), 'Vault task reports vault_unavailable when glpi-vault absent');
$t->assertTrue(!empty($vaultRes['warning']), 'Vault task emits fail-open warning');
$t->assertTrue(!isset($vaultRes['password']), 'Zero plaintext password in fail-open vault result');

// Local SIEM audit buffer still captures events even when glpi-siem-bridge is absent.
$auditLog = $emptyBridge->getLocalAuditLog();
$t->assertTrue(count($auditLog) >= 2, 'Local audit buffer records case creation and vault handoff');
$t->assertSame(false, $auditLog[0]['siem_sent'], 'siem_sent is false when glpi-siem-bridge absent');

// --- 2. Connected mode: all 5 companion plugins active ---
$realtimeEvents = [];
$siemEvents = [];

$connectedBridge = new EcosystemBridge([
    'vault' => static fn(string $caseId, string $stepId): array => [
        'vault_ref'   => 'VLT-' . $caseId,
        'handoff_url' => 'https://glpi.example.org/vault/one-time/xyz',
    ],
    'approvalflow' => static fn(string $caseId, $bp, array $roles): array => [
        'approval_ref' => 'AF-' . $caseId,
        'roles'        => $roles,
    ],
    'runbooks' => static fn(string $caseId, string $slug): array => [
        'runbook_ref' => 'RB-' . $slug,
    ],
    'realtime' => static function (string $event, array $payload) use (&$realtimeEvents): void {
        $realtimeEvents[] = ['event' => $event, 'payload' => $payload];
    },
    'siem' => static function (array $event) use (&$siemEvents): void {
        $siemEvents[] = $event;
    },
]);

$connectedEngine = new LifecycleEngine($registry, $connectedBridge);
$connCase = $connectedEngine->createCase(
    $registry->get('arrival-engineering'),
    ['full_name' => 'Connected User', 'email' => 'connected@example.org'],
    new DateTimeImmutable('2026-08-10'),
    ['case_id' => 'ARR-CONN-01']
);

$t->assertSame('approvalflow', $connCase->approvalMode, 'Uses glpi-approvalflow in connected mode');
$t->assertSame('AF-ARR-CONN-01', $connCase->approvalRef, 'Stores glpi-approvalflow reference');
$t->assertSame('RB-onboarding-engineering-checklist', $connCase->runbookRef, 'Attaches glpi-runbooks checklist');
$t->assertTrue(count($realtimeEvents) >= 1, 'Pushes live event to glpi-realtime');
$t->assertTrue(count($siemEvents) >= 1, 'Emits NIS2/ISO-27001 event to glpi-siem-bridge');
$t->assertSame(['NIS2', 'ISO-27001'], $siemEvents[0]['compliance'], 'SIEM event tagged with NIS2 and ISO-27001');

// --- 3. Fault-tolerant fail-open: companion plugin throws exception ---
$throwingBridge = new EcosystemBridge([
    'vault'        => static function (): array {
        throw new RuntimeException('Vault backend unreachable');
    },
    'approvalflow' => static function (): array {
        throw new RuntimeException('ApprovalFlow DB error');
    },
    'runbooks'     => static function (): array {
        throw new RuntimeException('Runbooks timeout');
    },
    'realtime'     => static function (): void {
        throw new RuntimeException('WebSocket server down');
    },
    'siem'         => static function (): void {
        throw new RuntimeException('SIEM sink down');
    },
]);

$resilientEngine = new LifecycleEngine($registry, $throwingBridge);
$resCase = $resilientEngine->createCase(
    $registry->get('arrival-engineering'),
    ['full_name' => 'Resilient User', 'email' => 'resilient@example.org'],
    new DateTimeImmutable('2026-08-15'),
    ['case_id' => 'ARR-RES-01']
);
$t->assertSame(LifecycleCase::STATUS_AWAITING_APPROVAL, $resCase->status, 'Case creation still succeeds when all companion plugins throw');
$t->assertSame('local_fallback', $resCase->approvalMode, 'ApprovalFlow exception fails open to local_fallback');

$t->finish('ecosystem_failopen_test');
