<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — Quarterly Role-Drift & Access Recertification Engine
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

final class AccessRecertifier
{
    public const RISK_NONE   = 'none';
    public const RISK_LOW    = 'low';
    public const RISK_MEDIUM = 'medium';
    public const RISK_HIGH   = 'high';

    public const DEFAULT_CAMPAIGN_DUE_DAYS = 14;

    /**
     * Group name substrings indicating elevated / privileged access when not
     * explicitly annotated in the directory snapshot.
     */
    private const PRIVILEGED_GROUP_KEYWORDS = [
        'admin',
        'breakglass',
        'prod',
        'root',
        'priv',
        'secops',
        'domain',
        'global',
        'finance-approve',
    ];

    /**
     * Compare a user's current AD/Entra groups and SaaS/M365 licenses against their
     * current role Blueprint (and optionally their previous Blueprint after internal mobility)
     * to detect privilege creep and missing entitlements.
     *
     * @param array<string, mixed>       $userContext      Must include email & full_name (optional employee_id, manager_email, department, job_role).
     * @param Blueprint                  $targetBlueprint  Expected entitlements for the user's current role.
     * @param list<string|array<string, mixed>> $currentGroups    Current AD/Entra group names or objects (['name' => ..., 'privileged' => bool]).
     * @param list<string|array<string, mixed>> $currentLicenses  Current license SKUs or objects (['sku' => ..., 'high_privilege' => bool]).
     * @param Blueprint|null             $previousBlueprint Optional prior role blueprint (e.g. before mobility transfer).
     * @return array<string, mixed>
     */
    public function detectDrift(
        array $userContext,
        Blueprint $targetBlueprint,
        array $currentGroups,
        array $currentLicenses,
        ?Blueprint $previousBlueprint = null,
    ): array {
        LifecycleCase::assertNoPlaintextSecrets($userContext);
        LifecycleCase::assertNoPlaintextSecrets($currentGroups);
        LifecycleCase::assertNoPlaintextSecrets($currentLicenses);

        $email = trim((string) ($userContext['email'] ?? ''));
        $fullName = trim((string) ($userContext['full_name'] ?? ''));
        if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || $fullName === '') {
            throw new InvalidArgumentException('User context must include a valid full_name and email.');
        }

        $targetGroups = $this->indexBlueprintGroups($targetBlueprint);
        $prevGroups = $previousBlueprint !== null ? $this->indexBlueprintGroups($previousBlueprint) : [];
        $targetLicenses = $this->indexBlueprintLicenses($targetBlueprint);
        $prevLicenses = $previousBlueprint !== null ? $this->indexBlueprintLicenses($previousBlueprint) : [];

        $normalizedCurrentGroups = [];
        foreach ($currentGroups as $entry) {
            if (is_array($entry)) {
                $name = trim((string) ($entry['name'] ?? ''));
                $explicitPriv = !empty($entry['privileged']);
            } else {
                $name = trim((string) $entry);
                $explicitPriv = false;
            }
            if ($name === '') {
                continue;
            }
            $key = strtolower($name);
            $normalizedCurrentGroups[$key] = [
                'name'       => $name,
                'privileged' => $explicitPriv,
            ];
        }

        $normalizedCurrentLicenses = [];
        foreach ($currentLicenses as $entry) {
            if (is_array($entry)) {
                $sku = trim((string) ($entry['sku'] ?? ''));
                $explicitHigh = !empty($entry['high_privilege']);
            } else {
                $sku = trim((string) $entry);
                $explicitHigh = false;
            }
            if ($sku === '') {
                continue;
            }
            $key = strtolower($sku);
            $normalizedCurrentLicenses[$key] = [
                'sku'            => $sku,
                'high_privilege' => $explicitHigh,
            ];
        }

        $excessGroups = [];
        foreach ($normalizedCurrentGroups as $key => $grp) {
            if (!isset($targetGroups[$key])) {
                $fromPrev = isset($prevGroups[$key]);
                $isPriv = $grp['privileged']
                    || ($fromPrev && !empty($prevGroups[$key]['privileged']))
                    || $this->looksPrivilegedGroup($grp['name']);

                $excessGroups[] = [
                    'name'               => $grp['name'],
                    'is_privileged'      => $isPriv,
                    'from_previous_role' => $fromPrev,
                    'reason'             => $fromPrev
                        ? sprintf('Leftover group from previous blueprint "%s"', $previousBlueprint?->id ?? '')
                        : sprintf('Not permitted by target blueprint "%s"', $targetBlueprint->id),
                ];
            }
        }

        $missingGroups = [];
        foreach ($targetGroups as $key => $grp) {
            if (!isset($normalizedCurrentGroups[$key])) {
                $missingGroups[] = [
                    'name'          => $grp['name'],
                    'is_privileged' => $grp['privileged'],
                ];
            }
        }

        $excessLicenses = [];
        foreach ($normalizedCurrentLicenses as $key => $lic) {
            if (!isset($targetLicenses[$key])) {
                $fromPrev = isset($prevLicenses[$key]);
                $isHigh = $lic['high_privilege']
                    || ($fromPrev && !empty($prevLicenses[$key]['high_privilege']));

                $excessLicenses[] = [
                    'sku'                => $lic['sku'],
                    'high_privilege'     => $isHigh,
                    'from_previous_role' => $fromPrev,
                    'reason'             => $fromPrev
                        ? sprintf('Leftover license from previous blueprint "%s"', $previousBlueprint?->id ?? '')
                        : sprintf('Not included in target blueprint "%s"', $targetBlueprint->id),
                ];
            }
        }

        $missingLicenses = [];
        foreach ($targetLicenses as $key => $lic) {
            if (!isset($normalizedCurrentLicenses[$key])) {
                $missingLicenses[] = [
                    'sku'            => $lic['sku'],
                    'high_privilege' => $lic['high_privilege'],
                ];
            }
        }

        $hasPrivilegeCreep = $excessGroups !== [] || $excessLicenses !== [];
        $hasPrivilegedCreep = false;
        $driftScore = 0;

        foreach ($excessGroups as $eg) {
            if ($eg['is_privileged']) {
                $hasPrivilegedCreep = true;
                $driftScore += 30;
            } else {
                $driftScore += 10;
            }
        }
        foreach ($excessLicenses as $el) {
            if ($el['high_privilege']) {
                $hasPrivilegedCreep = true;
                $driftScore += 25;
            } else {
                $driftScore += 10;
            }
        }
        $driftScore += (count($missingGroups) + count($missingLicenses)) * 2;
        $driftScore = min(100, $driftScore);

        $riskLevel = self::RISK_NONE;
        if ($hasPrivilegedCreep) {
            $riskLevel = self::RISK_HIGH;
        } elseif ($hasPrivilegeCreep) {
            $riskLevel = self::RISK_MEDIUM;
        } elseif ($missingGroups !== [] || $missingLicenses !== []) {
            $riskLevel = self::RISK_LOW;
        }

        return [
            'employee_id'          => trim((string) ($userContext['employee_id'] ?? $email)),
            'full_name'            => $fullName,
            'email'                => $email,
            'manager_email'        => trim((string) ($userContext['manager_email'] ?? 'unassigned@local')),
            'department'           => trim((string) ($userContext['department'] ?? $targetBlueprint->department)),
            'job_role'             => trim((string) ($userContext['job_role'] ?? $targetBlueprint->jobRole)),
            'target_blueprint_id'  => $targetBlueprint->id,
            'previous_blueprint_id' => $previousBlueprint?->id,
            'excess_groups'        => $excessGroups,
            'missing_groups'       => $missingGroups,
            'excess_licenses'      => $excessLicenses,
            'missing_licenses'     => $missingLicenses,
            'has_privilege_creep'  => $hasPrivilegeCreep,
            'has_privileged_creep' => $hasPrivilegedCreep,
            'risk_level'           => $riskLevel,
            'drift_score'          => $driftScore,
        ];
    }

    /**
     * Generate a quarterly manager access recertification campaign checklist
     * from a batch of drift evaluation reports.
     *
     * @param list<array<string, mixed>> $driftReports
     * @return array<string, mixed>
     */
    public function generateCampaign(
        string $quarter,
        array $driftReports,
        ?DateTimeImmutable $now = null,
        int $dueDays = self::DEFAULT_CAMPAIGN_DUE_DAYS,
    ): array {
        $quarterLabel = strtoupper(trim($quarter));
        if ($quarterLabel === '' || !preg_match('/^\d{4}-Q[1-4]$/', $quarterLabel)) {
            throw new InvalidArgumentException('Campaign quarter must match YYYY-Q1..YYYY-Q4 (e.g. 2026-Q3).');
        }

        $today = ($now ?? new DateTimeImmutable('today'))->setTime(0, 0, 0);
        $dueDate = BlueprintRegistry::applyDayOffset($today, max(1, $dueDays));
        $campaignId = 'RECERT-' . $quarterLabel;

        $managerChecklists = [];
        $usersWithDrift = 0;
        $highRiskUsers = 0;
        $totalExcessGroups = 0;
        $totalExcessLicenses = 0;
        $totalChecklistItems = 0;

        foreach ($driftReports as $report) {
            LifecycleCase::assertNoPlaintextSecrets($report);

            $excessGroups = (array) ($report['excess_groups'] ?? []);
            $excessLicenses = (array) ($report['excess_licenses'] ?? []);
            $hasCreep = !empty($report['has_privilege_creep']);

            if ($hasCreep) {
                $usersWithDrift++;
            }
            if (($report['risk_level'] ?? '') === self::RISK_HIGH) {
                $highRiskUsers++;
            }

            $totalExcessGroups += count($excessGroups);
            $totalExcessLicenses += count($excessLicenses);

            if (!$hasCreep) {
                continue;
            }

            $managerEmail = trim((string) ($report['manager_email'] ?? 'unassigned@local'));
            if ($managerEmail === '') {
                $managerEmail = 'unassigned@local';
            }

            if (!isset($managerChecklists[$managerEmail])) {
                $managerChecklists[$managerEmail] = [
                    'manager_email' => $managerEmail,
                    'due_date'      => $dueDate->format('Y-m-d'),
                    'pending_count' => 0,
                    'items'         => [],
                ];
            }

            $employeeId = (string) ($report['employee_id'] ?? '');
            $employeeEmail = (string) ($report['email'] ?? '');
            $fullName = (string) ($report['full_name'] ?? '');
            $targetBpId = (string) ($report['target_blueprint_id'] ?? '');

            foreach ($excessGroups as $eg) {
                $totalChecklistItems++;
                $managerChecklists[$managerEmail]['pending_count']++;
                $managerChecklists[$managerEmail]['items'][] = [
                    'item_id'            => sprintf('%s-GRP-%03d', $campaignId, $totalChecklistItems),
                    'employee_id'        => $employeeId,
                    'employee_email'     => $employeeEmail,
                    'full_name'          => $fullName,
                    'target_blueprint'   => $targetBpId,
                    'entitlement_type'   => 'ad_group',
                    'entitlement_name'   => (string) ($eg['name'] ?? ''),
                    'is_privileged'      => !empty($eg['is_privileged']),
                    'from_previous_role' => !empty($eg['from_previous_role']),
                    'reason'             => (string) ($eg['reason'] ?? ''),
                    'recommended_action' => 'revoke',
                    'decision'           => 'pending',
                ];
            }

            foreach ($excessLicenses as $el) {
                $totalChecklistItems++;
                $managerChecklists[$managerEmail]['pending_count']++;
                $managerChecklists[$managerEmail]['items'][] = [
                    'item_id'            => sprintf('%s-LIC-%03d', $campaignId, $totalChecklistItems),
                    'employee_id'        => $employeeId,
                    'employee_email'     => $employeeEmail,
                    'full_name'          => $fullName,
                    'target_blueprint'   => $targetBpId,
                    'entitlement_type'   => 'license',
                    'entitlement_name'   => (string) ($el['sku'] ?? ''),
                    'is_privileged'      => !empty($el['high_privilege']),
                    'from_previous_role' => !empty($el['from_previous_role']),
                    'reason'             => (string) ($el['reason'] ?? ''),
                    'recommended_action' => 'revoke',
                    'decision'           => 'pending',
                ];
            }
        }

        return [
            'campaign_id'  => $campaignId,
            'quarter'      => $quarterLabel,
            'generated_at' => $today->format('Y-m-d'),
            'due_date'     => $dueDate->format('Y-m-d'),
            'summary'      => [
                'total_users'           => count($driftReports),
                'users_with_drift'      => $usersWithDrift,
                'high_risk_users'       => $highRiskUsers,
                'total_excess_groups'   => $totalExcessGroups,
                'total_excess_licenses' => $totalExcessLicenses,
                'total_checklist_items' => $totalChecklistItems,
                'managers_notified'     => count($managerChecklists),
            ],
            'manager_checklists' => $managerChecklists,
        ];
    }

    /**
     * @return array<string, array{name: string, privileged: bool}>
     */
    private function indexBlueprintGroups(Blueprint $blueprint): array
    {
        $indexed = [];
        foreach ($blueprint->adGroups as $group) {
            $name = trim((string) ($group['name'] ?? ''));
            if ($name === '') {
                continue;
            }
            $indexed[strtolower($name)] = [
                'name'       => $name,
                'privileged' => !empty($group['privileged']),
            ];
        }

        return $indexed;
    }

    /**
     * @return array<string, array{sku: string, high_privilege: bool}>
     */
    private function indexBlueprintLicenses(Blueprint $blueprint): array
    {
        $indexed = [];
        foreach ($blueprint->softwareLicenses as $license) {
            $sku = trim((string) ($license['sku'] ?? ''));
            if ($sku === '') {
                continue;
            }
            $indexed[strtolower($sku)] = [
                'sku'            => $sku,
                'high_privilege' => !empty($license['high_privilege']),
            ];
        }

        return $indexed;
    }

    private function looksPrivilegedGroup(string $groupName): bool
    {
        $lower = strtolower($groupName);
        foreach (self::PRIVILEGED_GROUP_KEYWORDS as $kw) {
            if (str_contains($lower, $kw)) {
                return true;
            }
        }

        return false;
    }
}
