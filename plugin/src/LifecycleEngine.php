<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — HR Lifecycle Orchestration Engine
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
use RuntimeException;

final class LifecycleEngine
{
    public function __construct(
        private readonly BlueprintRegistry $registry,
        private readonly EcosystemBridge $bridge,
    ) {
    }

    /**
     * Create a new HR lifecycle case from a blueprint and employee subject.
     *
     * @param array<string, mixed> $subject
     * @param array<string, mixed> $options
     */
    public function createCase(
        Blueprint $blueprint,
        array $subject,
        DateTimeImmutable $effectiveDate,
        array $options = [],
    ): LifecycleCase {
        LifecycleCase::assertNoPlaintextSecrets($subject);
        LifecycleCase::assertNoPlaintextSecrets($options);

        $fullName = trim((string) ($subject['full_name'] ?? ''));
        $email = trim((string) ($subject['email'] ?? ''));
        $employeeId = trim((string) ($subject['employee_id'] ?? ''));
        if ($fullName === '' || $email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            throw new InvalidArgumentException('Subject must include a valid full_name and email.');
        }

        $caseId = isset($options['case_id']) && trim((string) $options['case_id']) !== ''
            ? trim((string) $options['case_id'])
            : self::generateCaseId($blueprint->caseType);

        $isEmergency = !empty($options['emergency']);
        $startAsDraft = !empty($options['draft']);
        $actor = trim((string) ($options['actor'] ?? 'system'));

        $expandedTasks = $this->registry->expandTasks($blueprint, $effectiveDate);
        $requiredRoles = $blueprint->effectiveApprovalRoles($isEmergency);
        $warnings = [];

        $approvalMode = 'none';
        $approvalRef = null;
        $initialStatus = $startAsDraft ? LifecycleCase::STATUS_DRAFT : LifecycleCase::STATUS_IN_PROGRESS;

        if (!$startAsDraft && $requiredRoles !== []) {
            $initialStatus = LifecycleCase::STATUS_AWAITING_APPROVAL;
            foreach ($expandedTasks as &$task) {
                if (!empty($task['requires_approval']) || !empty($task['n8n_action'])) {
                    $task['status'] = LifecycleCase::TASK_BLOCKED_APPROVAL;
                }
            }
            unset($task);

            $approvalResult = $this->bridge->requestApproval($caseId, $blueprint, $requiredRoles, $subject, $isEmergency);
            $approvalMode = (string) ($approvalResult['mode'] ?? 'local_fallback');
            $approvalRef = isset($approvalResult['approval_ref']) ? (string) $approvalResult['approval_ref'] : null;
            if (!empty($approvalResult['warning'])) {
                $warnings[] = (string) $approvalResult['warning'];
            }
        }

        // Attach role checklist via glpi-runbooks (fail-open).
        $runbookRef = null;
        if ($blueprint->runbookSlug !== null) {
            $rbResult = $this->bridge->attachRunbook($caseId, $blueprint->runbookSlug, $subject);
            $runbookRef = isset($rbResult['runbook_ref']) ? (string) $rbResult['runbook_ref'] : null;
            if (!empty($rbResult['warning'])) {
                $warnings[] = (string) $rbResult['warning'];
            }
        }

        $normalizedSubject = [
            'employee_id'   => $employeeId !== '' ? $employeeId : $caseId,
            'full_name'     => $fullName,
            'email'         => $email,
            'department'    => trim((string) ($subject['department'] ?? $blueprint->department)),
            'job_role'      => trim((string) ($subject['job_role'] ?? $blueprint->jobRole)),
            'manager_email' => trim((string) ($subject['manager_email'] ?? '')),
            'contract_type' => trim((string) ($subject['contract_type'] ?? $blueprint->contractType)),
        ];

        $case = new LifecycleCase(
            id: $caseId,
            caseType: $blueprint->caseType,
            blueprintId: $blueprint->id,
            subject: $normalizedSubject,
            effectiveDate: $effectiveDate->setTime(0, 0, 0),
            status: $initialStatus,
            tasks: $expandedTasks,
            isEmergency: $isEmergency,
            requiredApprovalRoles: $requiredRoles,
            approvals: [],
            approvalMode: $approvalMode,
            approvalRef: $approvalRef,
            runbookRef: $runbookRef,
            warnings: $warnings,
        );

        $this->bridge->publishRealtime('onboarding.case.created', [
            'case_id'        => $case->id,
            'case_type'      => $case->caseType,
            'status'         => $case->status,
            'effective_date' => $case->effectiveDate->format('Y-m-d'),
        ]);

        $this->bridge->emitSiemEvent(
            eventType: 'onboarding.case.created',
            caseId: $case->id,
            actor: $actor,
            severity: $isEmergency ? 'high' : 'info',
            context: [
                'case_type'      => $case->caseType,
                'blueprint_id'   => $case->blueprintId,
                'employee_email' => $normalizedSubject['email'],
                'is_emergency'   => $isEmergency,
                'approval_mode'  => $approvalMode,
            ]
        );

        return $case;
    }

    /**
     * Activate a draft case, evaluating approval gates if required.
     */
    public function submitDraft(LifecycleCase $case, Blueprint $blueprint, string $actor = 'system'): LifecycleCase
    {
        if ($case->status !== LifecycleCase::STATUS_DRAFT) {
            throw new RuntimeException(sprintf('Case "%s" is not in draft status (current: %s).', $case->id, $case->status));
        }

        if ($case->requiredApprovalRoles !== [] && !$case->hasAllRequiredApprovals()) {
            $case->status = LifecycleCase::STATUS_AWAITING_APPROVAL;
            foreach ($case->tasks as $idx => $task) {
                if (!empty($task['requires_approval']) || !empty($task['n8n_action'])) {
                    $case->tasks[$idx]['status'] = LifecycleCase::TASK_BLOCKED_APPROVAL;
                }
            }
            $approvalResult = $this->bridge->requestApproval(
                $case->id,
                $blueprint,
                $case->requiredApprovalRoles,
                $case->subject,
                $case->isEmergency
            );
            $case->approvalMode = (string) ($approvalResult['mode'] ?? 'local_fallback');
            $case->approvalRef = isset($approvalResult['approval_ref']) ? (string) $approvalResult['approval_ref'] : null;
            if (!empty($approvalResult['warning'])) {
                $case->warnings[] = (string) $approvalResult['warning'];
            }
        } else {
            $case->status = LifecycleCase::STATUS_IN_PROGRESS;
        }

        $this->bridge->publishRealtime('onboarding.case.submitted', [
            'case_id' => $case->id,
            'status'  => $case->status,
            'actor'   => $actor,
        ]);

        return $case;
    }

    /**
     * Record an approval sign-off for a role; unlocks blocked tasks once all required roles approve.
     */
    public function approveCase(
        LifecycleCase $case,
        string $approver,
        string $role,
        ?string $comment = null,
    ): LifecycleCase {
        if ($case->status === LifecycleCase::STATUS_CANCELLED || $case->status === LifecycleCase::STATUS_COMPLETED) {
            throw new RuntimeException(sprintf('Cannot approve case "%s" in terminal status "%s".', $case->id, $case->status));
        }

        $case->approvals[$role] = [
            'approver'  => $approver,
            'decision'  => 'approved',
            'comment'   => $comment,
            'timestamp' => gmdate('c'),
        ];

        if ($case->hasAllRequiredApprovals() && $case->status === LifecycleCase::STATUS_AWAITING_APPROVAL) {
            $case->status = LifecycleCase::STATUS_IN_PROGRESS;
            foreach ($case->tasks as $idx => $task) {
                if (($task['status'] ?? '') === LifecycleCase::TASK_BLOCKED_APPROVAL) {
                    $case->tasks[$idx]['status'] = LifecycleCase::TASK_PENDING;
                }
            }
        }

        $this->bridge->emitSiemEvent(
            eventType: 'onboarding.approval.granted',
            caseId: $case->id,
            actor: $approver,
            severity: 'info',
            context: [
                'role'          => $role,
                'case_status'   => $case->status,
                'missing_roles' => $case->missingApprovalRoles(),
            ]
        );

        $this->bridge->publishRealtime('onboarding.case.approved', [
            'case_id'     => $case->id,
            'role'        => $role,
            'case_status' => $case->status,
        ]);

        return $case;
    }

    /**
     * Execute a single lifecycle task, enforcing approval gates, zero-plaintext vault handoff,
     * and signed n8n provisioning triggers.
     *
     * @param array<string, mixed> $extraPayload
     * @return array<string, mixed>
     */
    public function executeTask(
        LifecycleCase $case,
        string $stepId,
        ?N8nProvisioner $provisioner = null,
        string $actor = 'system',
        array $extraPayload = [],
    ): array {
        LifecycleCase::assertNoPlaintextSecrets($extraPayload);

        if (in_array($case->status, [LifecycleCase::STATUS_CANCELLED, LifecycleCase::STATUS_DRAFT], true)) {
            throw new RuntimeException(sprintf('Cannot execute tasks while case "%s" is "%s".', $case->id, $case->status));
        }

        $task = $case->getTask($stepId);
        if ($task === null) {
            throw new InvalidArgumentException(sprintf('Unknown step "%s" on case "%s".', $stepId, $case->id));
        }

        if (
            ($task['status'] ?? '') === LifecycleCase::TASK_BLOCKED_APPROVAL
            || (!empty($task['requires_approval']) && !$case->hasAllRequiredApprovals())
        ) {
            throw new RuntimeException(
                sprintf(
                    'Approval gate blocked step "%s" on case "%s". Missing approvals: %s',
                    $stepId,
                    $case->id,
                    implode(', ', $case->missingApprovalRoles())
                )
            );
        }

        $case->updateTask($stepId, ['status' => LifecycleCase::TASK_RUNNING]);

        $result = [
            'case_id' => $case->id,
            'step_id' => $stepId,
            'status'  => LifecycleCase::TASK_DONE,
        ];

        // Zero-plaintext credential handoff via glpi-vault.
        if (!empty($task['requires_vault'])) {
            $vaultResult = $this->bridge->createVaultHandoff($case->id, $stepId, $case->subject);
            LifecycleCase::assertNoPlaintextSecrets($vaultResult);

            if (!empty($vaultResult['available'])) {
                $case->updateTask($stepId, [
                    'status'    => LifecycleCase::TASK_DONE,
                    'vault_ref' => (string) $vaultResult['vault_ref'],
                ]);
                $result['vault_ref'] = (string) $vaultResult['vault_ref'];
                $result['handoff_url'] = (string) ($vaultResult['handoff_url'] ?? '');
            } else {
                // Fail-open warning: never generate or store a plaintext password locally.
                $warning = (string) ($vaultResult['warning'] ?? 'glpi-vault unavailable; perform out-of-band credential handoff.');
                $case->warnings[] = $warning;
                $case->updateTask($stepId, [
                    'status'     => LifecycleCase::TASK_DONE,
                    'vault_ref'  => null,
                    'last_error' => $warning,
                ]);
                $result['vault_unavailable'] = true;
                $result['warning'] = $warning;
            }

            $this->bridge->emitSiemEvent(
                eventType: 'onboarding.vault.handoff',
                caseId: $case->id,
                actor: $actor,
                severity: 'info',
                context: [
                    'step_id'         => $stepId,
                    'vault_available' => !empty($vaultResult['available']),
                    'vault_ref'       => $result['vault_ref'] ?? null,
                ]
            );
        } elseif (!empty($task['n8n_action'])) {
            if ($provisioner === null) {
                $case->updateTask($stepId, [
                    'status'     => LifecycleCase::TASK_FAILED,
                    'last_error' => 'N8nProvisioner is not configured.',
                ]);
                throw new RuntimeException('N8nProvisioner is required to execute n8n provisioning steps.');
            }

            $action = (string) $task['n8n_action'];
            $payload = array_merge([
                'case_id'        => $case->id,
                'case_type'      => $case->caseType,
                'step_id'        => $stepId,
                'employee_id'    => $case->subject['employee_id'] ?? '',
                'employee_email' => $case->subject['email'] ?? '',
                'full_name'      => $case->subject['full_name'] ?? '',
                'department'     => $case->subject['department'] ?? '',
                'job_role'       => $case->subject['job_role'] ?? '',
                'effective_date' => $case->effectiveDate->format('Y-m-d'),
            ], $extraPayload);

            $dispatch = $provisioner->trigger($case->id, $stepId, $action, $payload);
            if (!empty($dispatch['ok'])) {
                $case->updateTask($stepId, [
                    'status'       => LifecycleCase::TASK_DONE,
                    'external_ref' => (string) ($dispatch['idempotency_key'] ?? ''),
                    'last_error'   => null,
                ]);
                $result['n8n_dispatch'] = $dispatch;
            } else {
                $err = (string) ($dispatch['error'] ?? 'n8n provisioning call failed');
                $case->updateTask($stepId, [
                    'status'     => LifecycleCase::TASK_FAILED,
                    'last_error' => $err,
                ]);
                $result['status'] = LifecycleCase::TASK_FAILED;
                $result['error'] = $err;
            }

            $siemEvent = match ($action) {
                'create_ad_user'  => 'onboarding.account.created',
                'disable_ad_user' => 'onboarding.account.disabled',
                'revoke_sessions' => 'onboarding.session.revoked',
                'assign_licenses' => 'onboarding.licenses.assigned',
                'transfer_groups' => 'onboarding.groups.transferred',
                default           => 'onboarding.provisioning.executed',
            };

            $this->bridge->emitSiemEvent(
                eventType: $siemEvent,
                caseId: $case->id,
                actor: $actor,
                severity: in_array($action, ['revoke_sessions', 'disable_ad_user'], true) ? 'high' : 'info',
                context: [
                    'action'          => $action,
                    'idempotency_key' => $dispatch['idempotency_key'] ?? ($case->id . ':' . $stepId),
                    'ok'              => !empty($dispatch['ok']),
                    'employee_email'  => $case->subject['email'] ?? '',
                ]
            );
        } else {
            $case->updateTask($stepId, ['status' => LifecycleCase::TASK_DONE]);
        }

        if ($case->isAllTasksFinished()) {
            $case->status = LifecycleCase::STATUS_COMPLETED;
        }

        $this->bridge->publishRealtime('onboarding.task.updated', [
            'case_id'            => $case->id,
            'step_id'            => $stepId,
            'task_status'        => $result['status'],
            'case_status'        => $case->status,
            'completion_percent' => $case->completionPercent(),
        ]);

        return $result;
    }

    /**
     * Cancel an active lifecycle case and mark pending tasks as skipped.
     */
    public function cancelCase(LifecycleCase $case, string $actor, string $reason): LifecycleCase
    {
        if ($case->status === LifecycleCase::STATUS_COMPLETED) {
            throw new RuntimeException(sprintf('Cannot cancel already completed case "%s".', $case->id));
        }

        $case->status = LifecycleCase::STATUS_CANCELLED;
        foreach ($case->tasks as $idx => $task) {
            if (in_array($task['status'] ?? '', [LifecycleCase::TASK_PENDING, LifecycleCase::TASK_BLOCKED_APPROVAL], true)) {
                $case->tasks[$idx]['status'] = LifecycleCase::TASK_SKIPPED;
            }
        }

        $this->bridge->emitSiemEvent(
            eventType: 'onboarding.case.cancelled',
            caseId: $case->id,
            actor: $actor,
            severity: 'warning',
            context: ['reason' => $reason]
        );

        $this->bridge->publishRealtime('onboarding.case.cancelled', [
            'case_id' => $case->id,
            'reason'  => $reason,
        ]);

        return $case;
    }

    /**
     * Compute SLA countdown and overdue task metrics for dashboard KPI cards.
     *
     * @return array<string, mixed>
     */
    public function computeSlaSummary(LifecycleCase $case, ?DateTimeImmutable $now = null): array
    {
        $today = ($now ?? new DateTimeImmutable('today'))->setTime(0, 0, 0);
        $diff = $today->diff($case->effectiveDate);
        $daysUntilEffective = (int) $diff->format('%r%a');

        $overdueTasks = 0;
        $overdueAssetReturns = 0;
        $pendingTasks = 0;

        foreach ($case->tasks as $task) {
            $status = (string) ($task['status'] ?? LifecycleCase::TASK_PENDING);
            if (in_array($status, [LifecycleCase::TASK_DONE, LifecycleCase::TASK_SKIPPED], true)) {
                continue;
            }
            $pendingTasks++;
            $dueDate = new DateTimeImmutable((string) $task['due_date']);
            if ($dueDate < $today) {
                $overdueTasks++;
                if ($case->caseType === Blueprint::TYPE_DEPARTURE && ($task['category'] ?? '') === 'hardware') {
                    $overdueAssetReturns++;
                }
            }
        }

        return [
            'days_until_effective'  => $daysUntilEffective,
            'pending_tasks'         => $pendingTasks,
            'overdue_tasks'         => $overdueTasks,
            'overdue_asset_returns' => $overdueAssetReturns,
            'sla_breached'          => $overdueTasks > 0,
            'completion_percent'    => $case->completionPercent(),
        ];
    }

    /**
     * Build a structured GLPI Ticket / Change sub-task generation plan for the case.
     *
     * @return list<array<string, mixed>>
     */
    public function buildGlpiTicketPlan(LifecycleCase $case): array
    {
        $plan = [];
        foreach ($case->tasks as $task) {
            $itemtype = ($task['glpi_itemtype'] ?? 'Ticket') === 'Change' ? 'Change' : 'Ticket';
            $plan[] = [
                'itemtype'        => $itemtype,
                'name'            => sprintf('[%s] %s — %s (%s)', strtoupper($case->caseType), $case->subject['full_name'] ?? '', $task['title'], $task['offset_label']),
                'due_date'        => $task['due_date'],
                'owner_group'     => $task['owner_group'],
                'step_id'         => $task['step_id'],
                'idempotency_key' => $case->id . ':' . $task['step_id'],
                'category'        => $task['category'],
            ];
        }

        return $plan;
    }

    private static function generateCaseId(string $caseType): string
    {
        $prefix = match ($caseType) {
            Blueprint::TYPE_ARRIVAL   => 'ARR',
            Blueprint::TYPE_DEPARTURE => 'DEP',
            Blueprint::TYPE_MOBILITY  => 'MOB',
            default                   => 'LFC',
        };

        return sprintf('%s-%s-%s', $prefix, gmdate('Ymd'), strtoupper(bin2hex(random_bytes(3))));
    }
}
