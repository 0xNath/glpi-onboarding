<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — HR Lifecycle Case Domain Model
 * -------------------------------------------------------------------------
 *
 * @copyright Copyright (C) 2026 0xNath
 * @license   GPL-3.0-or-later https://www.gnu.org/licenses/gpl-3.0.html
 * -------------------------------------------------------------------------
 */

declare(strict_types=1);

namespace GlpiPlugin\Onboarding;

use DateTimeImmutable;
use InvalidArgumentException;

final class LifecycleCase
{
    public const STATUS_DRAFT             = 'draft';
    public const STATUS_AWAITING_APPROVAL = 'awaiting_approval';
    public const STATUS_IN_PROGRESS       = 'in_progress';
    public const STATUS_COMPLETED         = 'completed';
    public const STATUS_CANCELLED         = 'cancelled';

    public const VALID_STATUSES = [
        self::STATUS_DRAFT,
        self::STATUS_AWAITING_APPROVAL,
        self::STATUS_IN_PROGRESS,
        self::STATUS_COMPLETED,
        self::STATUS_CANCELLED,
    ];

    public const TASK_PENDING          = 'pending';
    public const TASK_BLOCKED_APPROVAL = 'blocked_approval';
    public const TASK_RUNNING          = 'running';
    public const TASK_DONE             = 'done';
    public const TASK_FAILED           = 'failed';
    public const TASK_SKIPPED          = 'skipped';

    public const VALID_TASK_STATUSES = [
        self::TASK_PENDING,
        self::TASK_BLOCKED_APPROVAL,
        self::TASK_RUNNING,
        self::TASK_DONE,
        self::TASK_FAILED,
        self::TASK_SKIPPED,
    ];

    /**
     * Forbidden plaintext secret keys — glpi-onboarding NEVER stores or transmits
     * raw passwords. Initial credentials MUST be delegated to glpi-vault.
     */
    public const FORBIDDEN_SECRET_KEYS = [
        'password',
        'initial_password',
        'raw_password',
        'cleartext_password',
        'plaintext_password',
        'temp_password',
        'passwd',
        'secret_password',
    ];

    /**
     * @param array<string, mixed>       $subject
     * @param list<array<string, mixed>> $tasks
     * @param list<string>               $requiredApprovalRoles
     * @param array<string, array<string, mixed>> $approvals
     * @param list<string>               $warnings
     */
    public function __construct(
        public readonly string $id,
        public readonly string $caseType,
        public readonly string $blueprintId,
        public readonly array $subject,
        public readonly DateTimeImmutable $effectiveDate,
        public string $status,
        public array $tasks,
        public readonly bool $isEmergency = false,
        public array $requiredApprovalRoles = [],
        public array $approvals = [],
        public string $approvalMode = 'none',
        public ?string $approvalRef = null,
        public ?string $runbookRef = null,
        public array $warnings = [],
    ) {
        self::assertNoPlaintextSecrets($subject);
        if (!in_array($status, self::VALID_STATUSES, true)) {
            throw new InvalidArgumentException(sprintf('Invalid case status "%s".', $status));
        }
    }

    /**
     * Recursively assert that no forbidden plaintext password keys exist in any payload.
     *
     * @param array<mixed> $data
     */
    public static function assertNoPlaintextSecrets(array $data, string $path = ''): void
    {
        foreach ($data as $key => $value) {
            $normalized = strtolower((string) $key);
            if (in_array($normalized, self::FORBIDDEN_SECRET_KEYS, true)) {
                $location = $path !== '' ? $path . '.' . $key : (string) $key;
                throw new InvalidArgumentException(
                    sprintf(
                        'Security violation: plaintext secret field "%s" is forbidden. Use glpi-vault handoff references instead.',
                        $location
                    )
                );
            }
            if (is_array($value)) {
                $nextPath = $path !== '' ? $path . '.' . $key : (string) $key;
                self::assertNoPlaintextSecrets($value, $nextPath);
            }
        }
    }

    public function hasAllRequiredApprovals(): bool
    {
        foreach ($this->requiredApprovalRoles as $role) {
            if (!isset($this->approvals[$role]) || ($this->approvals[$role]['decision'] ?? '') !== 'approved') {
                return false;
            }
        }

        return true;
    }

    /**
     * @return list<string>
     */
    public function missingApprovalRoles(): array
    {
        $missing = [];
        foreach ($this->requiredApprovalRoles as $role) {
            if (!isset($this->approvals[$role]) || ($this->approvals[$role]['decision'] ?? '') !== 'approved') {
                $missing[] = $role;
            }
        }

        return $missing;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getTask(string $stepId): ?array
    {
        foreach ($this->tasks as $task) {
            if (($task['step_id'] ?? '') === $stepId) {
                return $task;
            }
        }

        return null;
    }

    /**
     * @param array<string, mixed> $updates
     */
    public function updateTask(string $stepId, array $updates): void
    {
        self::assertNoPlaintextSecrets($updates);

        if (isset($updates['status']) && !in_array($updates['status'], self::VALID_TASK_STATUSES, true)) {
            throw new InvalidArgumentException(sprintf('Invalid task status "%s".', (string) $updates['status']));
        }

        foreach ($this->tasks as $idx => $task) {
            if (($task['step_id'] ?? '') === $stepId) {
                $this->tasks[$idx] = array_merge($task, $updates);
                return;
            }
        }

        throw new InvalidArgumentException(sprintf('Task step "%s" not found in case "%s".', $stepId, $this->id));
    }

    public function isAllTasksFinished(): bool
    {
        foreach ($this->tasks as $task) {
            $status = (string) ($task['status'] ?? self::TASK_PENDING);
            if (!in_array($status, [self::TASK_DONE, self::TASK_SKIPPED], true)) {
                return false;
            }
        }

        return true;
    }

    public function completionPercent(): int
    {
        $total = count($this->tasks);
        if ($total === 0) {
            return 100;
        }

        $done = 0;
        foreach ($this->tasks as $task) {
            if (in_array($task['status'] ?? '', [self::TASK_DONE, self::TASK_SKIPPED], true)) {
                $done++;
            }
        }

        return (int) round(($done / $total) * 100);
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'id'                      => $this->id,
            'case_type'               => $this->caseType,
            'blueprint_id'            => $this->blueprintId,
            'subject'                 => $this->subject,
            'effective_date'          => $this->effectiveDate->format('Y-m-d'),
            'status'                  => $this->status,
            'is_emergency'            => $this->isEmergency,
            'required_approval_roles' => $this->requiredApprovalRoles,
            'approvals'               => $this->approvals,
            'approval_mode'           => $this->approvalMode,
            'approval_ref'            => $this->approvalRef,
            'runbook_ref'             => $this->runbookRef,
            'warnings'                => $this->warnings,
            'completion_percent'      => $this->completionPercent(),
            'tasks'                   => $this->tasks,
        ];
    }
}
