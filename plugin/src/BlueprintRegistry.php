<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — Blueprint Registry & Milestone Expander
 * -------------------------------------------------------------------------
 *
 * @copyright Copyright (C) 2026 0xNath
 * @license   GPL-3.0-or-later https://www.gnu.org/licenses/gpl-3.0.html
 * -------------------------------------------------------------------------
 */

declare(strict_types=1);

namespace GlpiPlugin\Onboarding;

use DateInterval;
use DateTimeImmutable;
use InvalidArgumentException;
use JsonException;

final class BlueprintRegistry
{
    /** @var array<string, Blueprint> */
    private array $blueprints = [];

    public function __construct(bool $loadBuiltins = true)
    {
        if ($loadBuiltins) {
            foreach (self::builtinDefinitions() as $def) {
                $this->register(Blueprint::fromArray($def));
            }
        }
    }

    public function register(Blueprint $blueprint): void
    {
        $this->blueprints[$blueprint->id] = $blueprint;
    }

    public function registerFromJson(string $json): Blueprint
    {
        try {
            $decoded = json_decode($json, true, 32, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new InvalidArgumentException('Invalid blueprint JSON: ' . $e->getMessage(), 0, $e);
        }

        if (!is_array($decoded)) {
            throw new InvalidArgumentException('Blueprint JSON root must be an object.');
        }

        $blueprint = Blueprint::fromArray($decoded);
        $this->register($blueprint);

        return $blueprint;
    }

    public function get(string $id): ?Blueprint
    {
        return $this->blueprints[$id] ?? null;
    }

    /**
     * @return list<Blueprint>
     */
    public function list(?string $caseType = null): array
    {
        $items = array_values($this->blueprints);
        if ($caseType === null) {
            return $items;
        }

        return array_values(array_filter(
            $items,
            static fn(Blueprint $bp): bool => $bp->caseType === $caseType
        ));
    }

    /**
     * Resolve the most specific blueprint matching the employee context.
     */
    public function resolveForContext(
        string $caseType,
        string $jobRole = '*',
        string $department = '*',
        string $contractType = 'permanent',
        int $entityId = 0,
    ): ?Blueprint {
        $best = null;
        $bestScore = -1;

        foreach ($this->blueprints as $bp) {
            if ($bp->caseType !== $caseType) {
                continue;
            }
            if ($bp->entityId !== 0 && $bp->entityId !== $entityId) {
                continue;
            }
            if ($bp->jobRole !== '*' && strcasecmp($bp->jobRole, $jobRole) !== 0) {
                continue;
            }
            if ($bp->department !== '*' && strcasecmp($bp->department, $department) !== 0) {
                continue;
            }
            if ($bp->contractType !== '*' && strcasecmp($bp->contractType, $contractType) !== 0) {
                continue;
            }

            $score = 0;
            if ($bp->entityId !== 0) {
                $score += 8;
            }
            if ($bp->jobRole !== '*') {
                $score += 4;
            }
            if ($bp->department !== '*') {
                $score += 2;
            }
            if ($bp->contractType !== '*') {
                $score += 1;
            }

            if ($score > $bestScore) {
                $bestScore = $score;
                $best = $bp;
            }
        }

        return $best;
    }

    /**
     * Expand blueprint tasks against an effective date, computing exact due dates,
     * offset labels (D-14, D-7, D-1, D+0, D+30), and GLPI Ticket/Change metadata.
     *
     * @return list<array<string, mixed>>
     */
    public function expandTasks(Blueprint $blueprint, DateTimeImmutable $effectiveDate): array
    {
        $baseDate = $effectiveDate->setTime(0, 0, 0);
        $expanded = [];

        foreach ($blueprint->tasks as $task) {
            $offsetDays = (int) ($task['offset_days'] ?? 0);
            $dueDate = self::applyDayOffset($baseDate, $offsetDays);
            $offsetLabel = $offsetDays < 0
                ? 'D' . $offsetDays
                : 'D+' . $offsetDays;

            $expanded[] = [
                'step_id'           => (string) $task['step_id'],
                'title'             => (string) $task['title'],
                'category'          => (string) ($task['category'] ?? 'general'),
                'offset_days'       => $offsetDays,
                'offset_label'      => $offsetLabel,
                'due_date'          => $dueDate->format('Y-m-d'),
                'owner_group'       => (string) ($task['owner_group'] ?? 'IT-ServiceDesk'),
                'n8n_action'        => isset($task['n8n_action']) && $task['n8n_action'] !== '' ? (string) $task['n8n_action'] : null,
                'requires_approval' => !empty($task['requires_approval']),
                'requires_vault'    => !empty($task['requires_vault']),
                'glpi_itemtype'     => (string) ($task['glpi_itemtype'] ?? 'Ticket'),
                'status'            => LifecycleCase::TASK_PENDING,
                'vault_ref'         => null,
                'external_ref'      => null,
                'last_error'        => null,
            ];
        }

        usort(
            $expanded,
            static fn(array $a, array $b): int => $a['offset_days'] <=> $b['offset_days']
        );

        return $expanded;
    }

    public static function applyDayOffset(DateTimeImmutable $date, int $offsetDays): DateTimeImmutable
    {
        if ($offsetDays === 0) {
            return $date;
        }

        $interval = new DateInterval('P' . abs($offsetDays) . 'D');
        return $offsetDays > 0 ? $date->add($interval) : $date->sub($interval);
    }

    /**
     * Built-in production blueprints for Arrival, Departure, and Internal Mobility.
     *
     * @return list<array<string, mixed>>
     */
    public static function builtinDefinitions(): array
    {
        return [
            [
                'id'            => 'arrival-standard',
                'name'          => 'Standard Employee Arrival',
                'case_type'     => Blueprint::TYPE_ARRIVAL,
                'job_role'      => '*',
                'department'    => '*',
                'entity_id'     => 0,
                'contract_type' => '*',
                'runbook_slug'  => 'onboarding-standard-checklist',
                'hardware_kit'  => ['laptop-standard', 'usb-c-dock', 'headset', 'access-badge'],
                'software_licenses' => [
                    ['sku' => 'M365-E3', 'high_privilege' => false],
                    ['sku' => 'VPN-Standard', 'high_privilege' => false],
                ],
                'ad_groups' => [
                    ['name' => 'GG-All-Employees', 'privileged' => false],
                    ['name' => 'GG-Intranet-Users', 'privileged' => false],
                ],
                'required_approvals' => [],
                'tasks' => [
                    [
                        'step_id'       => 'hw-procurement',
                        'title'         => 'Prepare hardware kit (laptop, dock, headset, badge)',
                        'category'      => 'hardware',
                        'offset_days'   => -14,
                        'owner_group'   => 'IT-Workplace',
                        'glpi_itemtype' => 'Ticket',
                    ],
                    [
                        'step_id'       => 'ad-account-create',
                        'title'         => 'Provision AD/Entra identity and mailbox',
                        'category'      => 'identity',
                        'offset_days'   => -7,
                        'owner_group'   => 'IT-IAM',
                        'n8n_action'    => 'create_ad_user',
                        'glpi_itemtype' => 'Change',
                    ],
                    [
                        'step_id'       => 'license-assign',
                        'title'         => 'Assign M365 & SaaS license bundle',
                        'category'      => 'licenses',
                        'offset_days'   => -5,
                        'owner_group'   => 'IT-IAM',
                        'n8n_action'    => 'assign_licenses',
                        'glpi_itemtype' => 'Ticket',
                    ],
                    [
                        'step_id'        => 'vault-credentials',
                        'title'          => 'Deliver one-time initial credentials via glpi-vault',
                        'category'       => 'security',
                        'offset_days'    => -1,
                        'owner_group'    => 'IT-IAM',
                        'requires_vault' => true,
                        'glpi_itemtype'  => 'Ticket',
                    ],
                    [
                        'step_id'       => 'day0-welcome',
                        'title'         => 'Day 0 welcome checklist & badge handover',
                        'category'      => 'onboarding',
                        'offset_days'   => 0,
                        'owner_group'   => 'HR-Operations',
                        'glpi_itemtype' => 'Ticket',
                    ],
                    [
                        'step_id'       => 'probation-check',
                        'title'         => 'D+30 probation IT & access review',
                        'category'      => 'governance',
                        'offset_days'   => 30,
                        'owner_group'   => 'HR-Operations',
                        'glpi_itemtype' => 'Ticket',
                    ],
                ],
            ],
            [
                'id'            => 'arrival-engineering',
                'name'          => 'Software Engineer Arrival (Privileged Dev)',
                'case_type'     => Blueprint::TYPE_ARRIVAL,
                'job_role'      => 'Software Engineer',
                'department'    => 'Engineering',
                'entity_id'     => 0,
                'contract_type' => 'permanent',
                'runbook_slug'  => 'onboarding-engineering-checklist',
                'hardware_kit'  => ['laptop-dev-32gb', 'usb-c-dock', 'headset', 'yubikey-5', 'access-badge'],
                'software_licenses' => [
                    ['sku' => 'M365-E5', 'high_privilege' => true],
                    ['sku' => 'GitHub-Enterprise', 'high_privilege' => false],
                    ['sku' => 'JetBrains-AllProducts', 'high_privilege' => false],
                ],
                'ad_groups' => [
                    ['name' => 'GG-All-Employees', 'privileged' => false],
                    ['name' => 'GG-Engineering-Dev', 'privileged' => false],
                    ['name' => 'GG-Prod-ReadOnly-Breakglass', 'privileged' => true],
                ],
                'required_approvals' => ['manager', 'it_security'],
                'tasks' => [
                    [
                        'step_id'       => 'hw-procurement',
                        'title'         => 'Procure developer workstation & YubiKey 5',
                        'category'      => 'hardware',
                        'offset_days'   => -14,
                        'owner_group'   => 'IT-Workplace',
                        'glpi_itemtype' => 'Ticket',
                    ],
                    [
                        'step_id'           => 'ad-account-create',
                        'title'             => 'Provision AD/Entra identity & privileged dev groups',
                        'category'          => 'identity',
                        'offset_days'       => -7,
                        'owner_group'       => 'IT-IAM',
                        'n8n_action'        => 'create_ad_user',
                        'requires_approval' => true,
                        'glpi_itemtype'     => 'Change',
                    ],
                    [
                        'step_id'           => 'license-assign',
                        'title'             => 'Assign M365 E5 & Engineering SaaS bundle',
                        'category'          => 'licenses',
                        'offset_days'       => -5,
                        'owner_group'       => 'IT-IAM',
                        'n8n_action'        => 'assign_licenses',
                        'requires_approval' => true,
                        'glpi_itemtype'     => 'Ticket',
                    ],
                    [
                        'step_id'        => 'vault-credentials',
                        'title'          => 'Deliver burn-after-reading bootstrap secret via glpi-vault',
                        'category'       => 'security',
                        'offset_days'    => -1,
                        'owner_group'    => 'IT-IAM',
                        'requires_vault' => true,
                        'glpi_itemtype'  => 'Ticket',
                    ],
                    [
                        'step_id'       => 'day0-welcome',
                        'title'         => 'Day 0 security briefing & MFA enrollment',
                        'category'      => 'onboarding',
                        'offset_days'   => 0,
                        'owner_group'   => 'IT-Security',
                        'glpi_itemtype' => 'Ticket',
                    ],
                    [
                        'step_id'       => 'probation-check',
                        'title'         => 'D+30 least-privilege access audit',
                        'category'      => 'governance',
                        'offset_days'   => 30,
                        'owner_group'   => 'IT-Security',
                        'glpi_itemtype' => 'Ticket',
                    ],
                ],
            ],
            [
                'id'            => 'departure-standard',
                'name'          => 'Standard Employee Departure',
                'case_type'     => Blueprint::TYPE_DEPARTURE,
                'job_role'      => '*',
                'department'    => '*',
                'entity_id'     => 0,
                'contract_type' => '*',
                'runbook_slug'  => 'offboarding-standard-checklist',
                'hardware_kit'  => ['laptop-return', 'badge-return', 'yubikey-return'],
                'software_licenses' => [],
                'ad_groups'     => [],
                'required_approvals' => ['manager'],
                'tasks' => [
                    [
                        'step_id'           => 'revoke-sessions',
                        'title'             => 'D-0 instant session & refresh token revocation',
                        'category'          => 'security',
                        'offset_days'       => 0,
                        'owner_group'       => 'IT-IAM',
                        'n8n_action'        => 'revoke_sessions',
                        'requires_approval' => true,
                        'glpi_itemtype'     => 'Change',
                    ],
                    [
                        'step_id'           => 'disable-ad-user',
                        'title'             => 'Disable AD/Entra account and block sign-in',
                        'category'          => 'identity',
                        'offset_days'       => 0,
                        'owner_group'       => 'IT-IAM',
                        'n8n_action'        => 'disable_ad_user',
                        'requires_approval' => true,
                        'glpi_itemtype'     => 'Change',
                    ],
                    [
                        'step_id'       => 'asset-return',
                        'title'         => 'Collect badge, laptop, and CMDB asset return',
                        'category'      => 'hardware',
                        'offset_days'   => 0,
                        'owner_group'   => 'IT-Workplace',
                        'glpi_itemtype' => 'Ticket',
                    ],
                    [
                        'step_id'       => 'mailbox-archive',
                        'title'         => 'D+30 legal hold check, mailbox archive & license reclamation',
                        'category'      => 'governance',
                        'offset_days'   => 30,
                        'owner_group'   => 'IT-IAM',
                        'glpi_itemtype' => 'Ticket',
                    ],
                ],
            ],
            [
                'id'            => 'mobility-internal',
                'name'          => 'Internal Mobility & Role Transfer',
                'case_type'     => Blueprint::TYPE_MOBILITY,
                'job_role'      => '*',
                'department'    => '*',
                'entity_id'     => 0,
                'contract_type' => '*',
                'runbook_slug'  => 'mobility-transfer-checklist',
                'hardware_kit'  => ['role-hardware-delta'],
                'software_licenses' => [
                    ['sku' => 'Role-Delta-Bundle', 'high_privilege' => false],
                ],
                'ad_groups'     => [
                    ['name' => 'GG-Target-Department', 'privileged' => false],
                ],
                'required_approvals' => ['manager'],
                'tasks' => [
                    [
                        'step_id'       => 'access-delta-review',
                        'title'         => 'Review old vs target role group & license delta',
                        'category'      => 'governance',
                        'offset_days'   => -7,
                        'owner_group'   => 'IT-IAM',
                        'glpi_itemtype' => 'Ticket',
                    ],
                    [
                        'step_id'           => 'transfer-groups',
                        'title'             => 'Remove legacy groups & assign target role groups',
                        'category'          => 'identity',
                        'offset_days'       => 0,
                        'owner_group'       => 'IT-IAM',
                        'n8n_action'        => 'transfer_groups',
                        'requires_approval' => true,
                        'glpi_itemtype'     => 'Change',
                    ],
                    [
                        'step_id'       => 'post-transfer-audit',
                        'title'         => 'D+14 confirm legacy privilege removal (SoD check)',
                        'category'      => 'security',
                        'offset_days'   => 14,
                        'owner_group'   => 'IT-Security',
                        'glpi_itemtype' => 'Ticket',
                    ],
                ],
            ],
        ];
    }
}
