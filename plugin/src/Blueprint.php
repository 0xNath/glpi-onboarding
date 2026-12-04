<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — Declarative HR Lifecycle Blueprint
 * -------------------------------------------------------------------------
 *
 * @copyright Copyright (C) 2026 0xNath
 * @license   GPL-3.0-or-later https://www.gnu.org/licenses/gpl-3.0.html
 * -------------------------------------------------------------------------
 */

declare(strict_types=1);

namespace GlpiPlugin\Onboarding;

use InvalidArgumentException;

final class Blueprint
{
    public const TYPE_ARRIVAL   = 'arrival';
    public const TYPE_DEPARTURE = 'departure';
    public const TYPE_MOBILITY  = 'mobility';

    public const VALID_TYPES = [
        self::TYPE_ARRIVAL,
        self::TYPE_DEPARTURE,
        self::TYPE_MOBILITY,
    ];

    public const VALID_CONTRACTS = [
        'permanent',
        'contractor',
        'intern',
        'executive',
        '*',
    ];

    /**
     * @param list<string>               $hardwareKit
     * @param list<array<string, mixed>> $softwareLicenses
     * @param list<array<string, mixed>> $adGroups
     * @param list<string>               $requiredApprovals
     * @param list<array<string, mixed>> $tasks
     */
    public function __construct(
        public readonly string $id,
        public readonly string $name,
        public readonly string $caseType,
        public readonly string $jobRole,
        public readonly string $department,
        public readonly int $entityId,
        public readonly string $contractType,
        public readonly array $hardwareKit,
        public readonly array $softwareLicenses,
        public readonly array $adGroups,
        public readonly array $requiredApprovals,
        public readonly array $tasks,
        public readonly ?string $runbookSlug = null,
    ) {
        $this->validate();
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $id = trim((string) ($data['id'] ?? ''));
        $name = trim((string) ($data['name'] ?? ''));
        $caseType = trim((string) ($data['case_type'] ?? ''));
        $jobRole = trim((string) ($data['job_role'] ?? '*'));
        $department = trim((string) ($data['department'] ?? '*'));
        $entityId = (int) ($data['entity_id'] ?? 0);
        $contractType = trim((string) ($data['contract_type'] ?? '*'));
        $runbookSlug = isset($data['runbook_slug']) && $data['runbook_slug'] !== ''
            ? trim((string) $data['runbook_slug'])
            : null;

        return new self(
            id: $id,
            name: $name,
            caseType: $caseType,
            jobRole: $jobRole !== '' ? $jobRole : '*',
            department: $department !== '' ? $department : '*',
            entityId: max(0, $entityId),
            contractType: $contractType !== '' ? $contractType : '*',
            hardwareKit: array_values(array_map('strval', (array) ($data['hardware_kit'] ?? []))),
            softwareLicenses: array_values((array) ($data['software_licenses'] ?? [])),
            adGroups: array_values((array) ($data['ad_groups'] ?? [])),
            requiredApprovals: array_values(array_unique(array_map('strval', (array) ($data['required_approvals'] ?? [])))),
            tasks: array_values((array) ($data['tasks'] ?? [])),
            runbookSlug: $runbookSlug,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'id'                 => $this->id,
            'name'               => $this->name,
            'case_type'          => $this->caseType,
            'job_role'           => $this->jobRole,
            'department'         => $this->department,
            'entity_id'          => $this->entityId,
            'contract_type'      => $this->contractType,
            'hardware_kit'       => $this->hardwareKit,
            'software_licenses'  => $this->softwareLicenses,
            'ad_groups'          => $this->adGroups,
            'required_approvals' => $this->requiredApprovals,
            'tasks'              => $this->tasks,
            'runbook_slug'       => $this->runbookSlug,
        ];
    }

    /**
     * Determine if this blueprint includes privileged groups, high-privilege licenses,
     * or explicit approval roles.
     */
    public function requiresApproval(): bool
    {
        if ($this->requiredApprovals !== []) {
            return true;
        }

        foreach ($this->adGroups as $group) {
            if (!empty($group['privileged'])) {
                return true;
            }
        }

        foreach ($this->softwareLicenses as $license) {
            if (!empty($license['high_privilege'])) {
                return true;
            }
        }

        return false;
    }

    /**
     * Compute effective required approval roles (including implicit security/IT approval
     * when privileged groups or high-privilege licenses are present).
     *
     * @return list<string>
     */
    public function effectiveApprovalRoles(bool $isEmergency = false): array
    {
        $roles = $this->requiredApprovals;

        foreach ($this->adGroups as $group) {
            if (!empty($group['privileged'])) {
                $roles[] = 'it_security';
                break;
            }
        }

        foreach ($this->softwareLicenses as $license) {
            if (!empty($license['high_privilege'])) {
                $roles[] = 'manager';
                break;
            }
        }

        if ($isEmergency && $this->caseType === self::TYPE_DEPARTURE) {
            $roles[] = 'hr';
            $roles[] = 'it_security';
        }

        return array_values(array_unique($roles));
    }

    private function validate(): void
    {
        if ($this->id === '' || !preg_match('/^[a-z0-9][a-z0-9._-]{1,63}$/', $this->id)) {
            throw new InvalidArgumentException('Blueprint id must be a valid slug (2-64 lowercase alphanumeric chars).');
        }

        if ($this->name === '') {
            throw new InvalidArgumentException('Blueprint name cannot be empty.');
        }

        if (!in_array($this->caseType, self::VALID_TYPES, true)) {
            throw new InvalidArgumentException(sprintf('Invalid blueprint case_type "%s".', $this->caseType));
        }

        if (!in_array($this->contractType, self::VALID_CONTRACTS, true)) {
            throw new InvalidArgumentException(sprintf('Invalid blueprint contract_type "%s".', $this->contractType));
        }

        if ($this->tasks === []) {
            throw new InvalidArgumentException('Blueprint must define at least one lifecycle task.');
        }

        $seenStepIds = [];
        foreach ($this->tasks as $task) {
            $stepId = trim((string) ($task['step_id'] ?? ''));
            $title = trim((string) ($task['title'] ?? ''));
            if ($stepId === '' || $title === '') {
                throw new InvalidArgumentException('Every blueprint task must define step_id and title.');
            }
            if (isset($seenStepIds[$stepId])) {
                throw new InvalidArgumentException(sprintf('Duplicate blueprint step_id "%s".', $stepId));
            }
            $seenStepIds[$stepId] = true;

            if (isset($task['n8n_action']) && $task['n8n_action'] !== null && $task['n8n_action'] !== '') {
                $action = (string) $task['n8n_action'];
                if (!in_array($action, N8nProvisioner::ALLOWED_ACTIONS, true)) {
                    throw new InvalidArgumentException(sprintf('Blueprint task "%s" references disallowed n8n action "%s".', $stepId, $action));
                }
            }
        }
    }
}
