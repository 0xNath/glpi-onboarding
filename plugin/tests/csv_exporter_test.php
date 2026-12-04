<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Onboarding\BlueprintRegistry;
use GlpiPlugin\Onboarding\CsvExporter;
use GlpiPlugin\Onboarding\EcosystemBridge;
use GlpiPlugin\Onboarding\LifecycleEngine;

$t = new TestRunner();

// 1. OWASP CSV formula-injection neutralization (=, +, -, @, \t, \r, \n).
$t->assertSame("'=CMD|' /C calc'!A0", CsvExporter::sanitizeCell("=CMD|' /C calc'!A0"), 'Neutralizes leading =');
$t->assertSame("'+1+1", CsvExporter::sanitizeCell('+1+1'), 'Neutralizes leading +');
$t->assertSame("'-2+3", CsvExporter::sanitizeCell('-2+3'), 'Neutralizes leading -');
$t->assertSame("'@SUM(A1:A2)", CsvExporter::sanitizeCell('@SUM(A1:A2)'), 'Neutralizes leading @');
$t->assertSame("'\t=1+1", CsvExporter::sanitizeCell("\t=1+1"), 'Neutralizes leading tab');
$t->assertSame("' =HYPERLINK(\"http://evil\")", CsvExporter::sanitizeCell("\r=HYPERLINK(\"http://evil\")"), 'Neutralizes leading CR + formula');
$t->assertSame("' =1+1", CsvExporter::sanitizeCell("\n=1+1"), 'Neutralizes leading LF + formula');
$t->assertSame("'  =SUM(1,2)", CsvExporter::sanitizeCell('  =SUM(1,2)'), 'Neutralizes leading spaces before formula');
$t->assertSame('Safe User Name', CsvExporter::sanitizeCell('Safe User Name'), 'Preserves safe text untouched');
$t->assertSame('Line1 Line2', CsvExporter::sanitizeCell("Line1\r\nLine2"), 'Collapses embedded newlines into spaces');

// 2. Export onboarding & offboarding cases with SLA & revocation evidence.
$registry = new BlueprintRegistry();
$bridge = new EcosystemBridge();
$engine = new LifecycleEngine($registry, $bridge);

$arrCase = $engine->createCase(
    $registry->get('arrival-standard'),
    [
        'employee_id'   => 'EMP-CSV-01',
        'full_name'     => '=HYPERLINK("https://evil.example","Alice")',
        'email'         => 'alice@example.org',
        'department'    => '+Finance',
        'job_role'      => 'Analyst',
        'manager_email' => 'mgr@example.org',
    ],
    new DateTimeImmutable('2026-07-20'),
    ['case_id' => 'ARR-CSV-001']
);

$depCase = $engine->createCase(
    $registry->get('departure-standard'),
    [
        'employee_id'   => 'EMP-CSV-02',
        'full_name'     => 'Marc Lefevre',
        'email'         => 'marc@example.org',
        'department'    => 'Operations',
        'job_role'      => 'Tech',
        'manager_email' => 'ops@example.org',
    ],
    new DateTimeImmutable('2026-07-05'),
    ['case_id' => 'DEP-CSV-002']
);

$csv = CsvExporter::exportCases([$arrCase, $depCase], $engine, new DateTimeImmutable('2026-07-10'));
$lines = array_values(array_filter(explode("\n", trim($csv)), static fn(string $l): bool => $l !== ''));

$t->assertSame(3, count($lines), 'CSV contains header + 2 case rows');
$t->assertTrue(str_contains($lines[0], 'revocation_status'), 'CSV header includes revocation_status');
$t->assertTrue(str_contains($lines[0], 'vault_handoff_ref'), 'CSV header includes vault_handoff_ref');
$t->assertTrue(!str_contains($lines[0], 'password'), 'CSV header never includes password column');

$row1 = str_getcsv($lines[1], ',', '"', '');
$row2 = str_getcsv($lines[2], ',', '"', '');

$t->assertSame('ARR-CSV-001', $row1[0], 'Row 1 case_id');
$t->assertSame("'=HYPERLINK(\"https://evil.example\",\"Alice\")", $row1[5], 'Formula in full_name neutralized in CSV output');
$t->assertSame("'+Finance", $row1[7], 'Formula in department neutralized in CSV output');
$t->assertSame('n/a', $row1[21], 'Arrival case revocation_status is n/a');

$t->assertSame('DEP-CSV-002', $row2[0], 'Row 2 case_id');
$t->assertSame('true', $row2[20], 'Past-due departure marks sla_breached=true');
$t->assertSame('awaiting_approval', $row2[21], 'Unapproved departure revocation_status is awaiting_approval');

// 3. Export SIEM audit log as formula-safe CSV.
$auditCsv = CsvExporter::exportAuditLog($bridge->getLocalAuditLog());
$auditLines = array_values(array_filter(explode("\n", trim($auditCsv)), static fn(string $l): bool => $l !== ''));
$t->assertTrue(count($auditLines) >= 3, 'Audit CSV contains header + emitted events');
$t->assertTrue(str_contains($auditLines[0], 'event_type'), 'Audit CSV header includes event_type');

// 4. Audit CSV rejects plaintext password fields.
$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => CsvExporter::exportAuditLog([
        ['event_type' => 'test', 'case_id' => 'X', 'password' => 'leaked'],
    ]),
    'CsvExporter enforces zero-plaintext password invariant on audit export'
);

$t->finish('csv_exporter_test');
