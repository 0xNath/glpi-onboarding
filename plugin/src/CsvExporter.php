<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — HR/IT Compliance CSV Exporter (OWASP Formula-Safe)
 * -------------------------------------------------------------------------
 *
 * @copyright Copyright (C) 2026 0xNath
 * @license   GPL-3.0-or-later https://www.gnu.org/licenses/gpl-3.0.html
 * -------------------------------------------------------------------------
 */

declare(strict_types=1);

namespace GlpiPlugin\Onboarding;

use DateTimeImmutable;
use RuntimeException;

final class CsvExporter
{
    /**
     * Characters that trigger spreadsheet formula injection (OWASP CSV Injection).
     */
    private const FORMULA_TRIGGERS = ['=', '+', '-', '@', "\t", "\r", "\n"];

    /**
     * Neutralize a single CSV cell against OWASP CSV formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`)
     * and collapse line breaks so every record remains strictly single-line.
     */
    public static function sanitizeCell(mixed $value): string
    {
        if ($value === null) {
            return '';
        }
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }

        $str = (string) $value;
        if ($str === '') {
            return '';
        }

        $needsNeutralize = in_array($str[0], self::FORMULA_TRIGGERS, true);
        if (!$needsNeutralize) {
            $trimmed = ltrim($str, " \t\r\n");
            if ($trimmed !== '' && in_array($trimmed[0], ['=', '+', '-', '@'], true)) {
                $needsNeutralize = true;
            }
        }

        // Collapse embedded CR/LF after inspecting the original leading byte.
        $singleLine = str_replace(["\r\n", "\r", "\n"], ' ', $str);

        if ($needsNeutralize) {
            return "'" . $singleLine;
        }

        return $singleLine;
    }

    /**
     * Export onboarding/offboarding/mobility cases with SLA & revocation evidence as RFC 4180 CSV.
     * Enforces the zero-plaintext password invariant on every exported record.
     *
     * @param list<LifecycleCase> $cases
     */
    public static function exportCases(
        array $cases,
        LifecycleEngine $engine,
        ?DateTimeImmutable $now = null,
    ): string {
        $today = ($now ?? new DateTimeImmutable('today'))->setTime(0, 0, 0);

        $headers = [
            'case_id',
            'case_type',
            'status',
            'blueprint_id',
            'employee_id',
            'full_name',
            'email',
            'department',
            'job_role',
            'manager_email',
            'effective_date',
            'is_emergency',
            'approval_mode',
            'approval_ref',
            'approvals_complete',
            'missing_approvals',
            'completion_percent',
            'days_until_effective',
            'overdue_tasks',
            'overdue_asset_returns',
            'sla_breached',
            'revocation_status',
            'vault_handoff_ref',
        ];

        $rows = [];
        foreach ($cases as $case) {
            // Enforce zero-plaintext password invariant before exporting.
            LifecycleCase::assertNoPlaintextSecrets($case->toArray());

            $sla = $engine->computeSlaSummary($case, $today);
            $revocationStatus = self::deriveRevocationStatus($case);
            $vaultRef = self::extractVaultRef($case);

            $rows[] = [
                $case->id,
                $case->caseType,
                $case->status,
                $case->blueprintId,
                (string) ($case->subject['employee_id'] ?? ''),
                (string) ($case->subject['full_name'] ?? ''),
                (string) ($case->subject['email'] ?? ''),
                (string) ($case->subject['department'] ?? ''),
                (string) ($case->subject['job_role'] ?? ''),
                (string) ($case->subject['manager_email'] ?? ''),
                $case->effectiveDate->format('Y-m-d'),
                $case->isEmergency,
                $case->approvalMode,
                $case->approvalRef ?? '',
                $case->hasAllRequiredApprovals(),
                implode(';', $case->missingApprovalRoles()),
                (string) $sla['completion_percent'],
                (string) $sla['days_until_effective'],
                (string) $sla['overdue_tasks'],
                (string) $sla['overdue_asset_returns'],
                (bool) $sla['sla_breached'],
                $revocationStatus,
                $vaultRef,
            ];
        }

        return self::renderCsv($headers, $rows);
    }

    /**
     * Export SIEM / compliance audit events as formula-safe CSV.
     *
     * @param list<array<string, mixed>> $auditEvents
     */
    public static function exportAuditLog(array $auditEvents): string
    {
        $headers = [
            'timestamp',
            'event_type',
            'case_id',
            'actor',
            'severity',
            'compliance',
            'siem_sent',
        ];

        $rows = [];
        foreach ($auditEvents as $event) {
            LifecycleCase::assertNoPlaintextSecrets($event);

            $compliance = is_array($event['compliance'] ?? null)
                ? implode(';', array_map('strval', $event['compliance']))
                : (string) ($event['compliance'] ?? '');

            $rows[] = [
                (string) ($event['timestamp'] ?? ''),
                (string) ($event['event_type'] ?? ''),
                (string) ($event['case_id'] ?? ''),
                (string) ($event['actor'] ?? ''),
                (string) ($event['severity'] ?? 'info'),
                $compliance,
                !empty($event['siem_sent']),
            ];
        }

        return self::renderCsv($headers, $rows);
    }

    /**
     * @param list<string>            $headers
     * @param list<list<mixed>>       $rows
     */
    private static function renderCsv(array $headers, array $rows): string
    {
        $stream = fopen('php://temp', 'r+');
        if ($stream === false) {
            throw new RuntimeException('Unable to open temporary CSV stream.');
        }

        try {
            fputcsv($stream, array_map([self::class, 'sanitizeCell'], $headers), ',', '"', '');
            foreach ($rows as $row) {
                fputcsv($stream, array_map([self::class, 'sanitizeCell'], $row), ',', '"', '');
            }
            rewind($stream);
            $content = stream_get_contents($stream);
            if (!is_string($content)) {
                throw new RuntimeException('Failed to read generated CSV stream.');
            }
            return $content;
        } finally {
            fclose($stream);
        }
    }

    private static function deriveRevocationStatus(LifecycleCase $case): string
    {
        if ($case->caseType !== Blueprint::TYPE_DEPARTURE) {
            return 'n/a';
        }

        $revokeTask = $case->getTask('revoke-sessions');
        $disableTask = $case->getTask('disable-ad-user');

        $revokeStatus = (string) ($revokeTask['status'] ?? '');
        $disableStatus = (string) ($disableTask['status'] ?? '');

        if ($revokeStatus === LifecycleCase::TASK_DONE && $disableStatus === LifecycleCase::TASK_DONE) {
            return 'revoked';
        }
        if ($revokeStatus === LifecycleCase::TASK_BLOCKED_APPROVAL || $disableStatus === LifecycleCase::TASK_BLOCKED_APPROVAL) {
            return 'awaiting_approval';
        }
        if ($revokeStatus === LifecycleCase::TASK_FAILED || $disableStatus === LifecycleCase::TASK_FAILED) {
            return 'failed';
        }

        return 'pending';
    }

    private static function extractVaultRef(LifecycleCase $case): string
    {
        foreach ($case->tasks as $task) {
            if (!empty($task['vault_ref'])) {
                return (string) $task['vault_ref'];
            }
        }

        return '';
    }
}
