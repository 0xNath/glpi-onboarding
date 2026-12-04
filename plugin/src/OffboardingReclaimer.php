<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — Departure Asset Return & SaaS License Reclamation Tracker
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

final class OffboardingReclaimer
{
    public const ASSET_STATUS_PENDING  = 'pending';
    public const ASSET_STATUS_RETURNED = 'returned';
    public const ASSET_STATUS_LOST     = 'lost';
    public const ASSET_STATUS_DAMAGED  = 'damaged';

    public const VALID_ASSET_STATUSES = [
        self::ASSET_STATUS_PENDING,
        self::ASSET_STATUS_RETURNED,
        self::ASSET_STATUS_LOST,
        self::ASSET_STATUS_DAMAGED,
    ];

    public const LICENSE_STATUS_ASSIGNED  = 'assigned';
    public const LICENSE_STATUS_RECLAIMED = 'reclaimed';
    public const LICENSE_STATUS_EXEMPT    = 'exempt';

    public const ESCALATION_NONE     = 'none';
    public const ESCALATION_MANAGER  = 'manager';
    public const ESCALATION_SECURITY = 'security';

    /**
     * Asset types that represent physical/cryptographic access credentials
     * and trigger immediate security escalation when unreturned past due.
     */
    public const HIGH_SECURITY_ASSET_TYPES = [
        'yubikey',
        'badge',
        'access_badge',
        'security_key',
        'smartcard',
        'vpn_token',
    ];

    public const N8N_RECLAIM_ACTION = 'reclaim_licenses';
    public const DEFAULT_SECURITY_ESCALATION_DAYS = 7;

    /**
     * Evaluate hardware asset returns, escalation flags, SaaS/M365 license savings,
     * and license reclamation gate eligibility for a departure case.
     *
     * @param list<array<string, mixed>> $assignedAssets
     * @param list<array<string, mixed>> $assignedLicenses
     * @return array<string, mixed>
     */
    public function evaluate(
        LifecycleCase $case,
        array $assignedAssets,
        array $assignedLicenses,
        ?DateTimeImmutable $now = null,
        string $currency = 'EUR',
        int $securityEscalationDays = self::DEFAULT_SECURITY_ESCALATION_DAYS,
    ): array {
        if ($case->caseType !== Blueprint::TYPE_DEPARTURE) {
            throw new InvalidArgumentException(
                sprintf('OffboardingReclaimer only applies to departure cases (got "%s").', $case->caseType)
            );
        }

        LifecycleCase::assertNoPlaintextSecrets($assignedAssets);
        LifecycleCase::assertNoPlaintextSecrets($assignedLicenses);

        $today = ($now ?? new DateTimeImmutable('today'))->setTime(0, 0, 0);
        $effectiveDate = $case->effectiveDate->setTime(0, 0, 0);
        $currencyCode = strtoupper(trim($currency)) !== '' ? strtoupper(trim($currency)) : 'EUR';
        $escalationThreshold = max(1, $securityEscalationDays);

        $evaluatedAssets = [];
        $unreturnedCount = 0;
        $overdueCount = 0;
        $managerEscalations = [];
        $securityEscalations = [];

        foreach ($assignedAssets as $asset) {
            $tag = trim((string) ($asset['asset_tag'] ?? $asset['id'] ?? ''));
            $type = strtolower(trim((string) ($asset['type'] ?? 'hardware')));
            $name = trim((string) ($asset['name'] ?? $type));
            $status = strtolower(trim((string) ($asset['status'] ?? self::ASSET_STATUS_PENDING)));

            if (!in_array($status, self::VALID_ASSET_STATUSES, true)) {
                throw new InvalidArgumentException(sprintf('Invalid asset return status "%s".', $status));
            }

            $dueDateStr = trim((string) ($asset['due_date'] ?? ''));
            $dueDate = $dueDateStr !== ''
                ? (new DateTimeImmutable($dueDateStr))->setTime(0, 0, 0)
                : $effectiveDate;

            $overdueDays = 0;
            if ($status !== self::ASSET_STATUS_RETURNED && $today > $dueDate) {
                $overdueDays = (int) $dueDate->diff($today)->format('%a');
            }

            $isHighSecAsset = in_array($type, self::HIGH_SECURITY_ASSET_TYPES, true);
            $escalationLevel = self::ESCALATION_NONE;

            if ($status === self::ASSET_STATUS_LOST) {
                $escalationLevel = self::ESCALATION_SECURITY;
            } elseif ($status !== self::ASSET_STATUS_RETURNED && $overdueDays > 0) {
                if ($isHighSecAsset || $case->isEmergency || $overdueDays >= $escalationThreshold) {
                    $escalationLevel = self::ESCALATION_SECURITY;
                } else {
                    $escalationLevel = self::ESCALATION_MANAGER;
                }
            }

            if ($status !== self::ASSET_STATUS_RETURNED) {
                $unreturnedCount++;
            }
            if ($overdueDays > 0) {
                $overdueCount++;
            }

            $item = [
                'asset_tag'        => $tag !== '' ? $tag : 'UNSET',
                'type'             => $type,
                'name'             => $name,
                'status'           => $status,
                'due_date'         => $dueDate->format('Y-m-d'),
                'returned_at'      => isset($asset['returned_at']) && $asset['returned_at'] !== '' ? (string) $asset['returned_at'] : null,
                'overdue_days'     => $overdueDays,
                'is_high_security' => $isHighSecAsset,
                'escalation_level' => $escalationLevel,
            ];

            $evaluatedAssets[] = $item;

            if ($escalationLevel === self::ESCALATION_SECURITY) {
                $securityEscalations[] = $item;
            } elseif ($escalationLevel === self::ESCALATION_MANAGER) {
                $managerEscalations[] = $item;
            }
        }

        $evaluatedLicenses = [];
        $reclaimedMonthly = 0.0;
        $pendingMonthly = 0.0;
        $reclaimableSkus = [];

        foreach ($assignedLicenses as $lic) {
            $sku = trim((string) ($lic['sku'] ?? ''));
            if ($sku === '') {
                throw new InvalidArgumentException('Every assigned license must specify a non-empty sku.');
            }
            $vendor = trim((string) ($lic['vendor'] ?? 'SaaS'));
            $monthlyCost = max(0.0, (float) ($lic['monthly_cost'] ?? 0.0));
            $annualCost = round($monthlyCost * 12, 2);
            $status = strtolower(trim((string) ($lic['status'] ?? self::LICENSE_STATUS_ASSIGNED)));

            if ($status === self::LICENSE_STATUS_RECLAIMED) {
                $reclaimedMonthly += $monthlyCost;
            } elseif ($status === self::LICENSE_STATUS_ASSIGNED) {
                $pendingMonthly += $monthlyCost;
                $reclaimableSkus[] = $sku;
            }

            $evaluatedLicenses[] = [
                'sku'          => $sku,
                'vendor'       => $vendor,
                'monthly_cost' => round($monthlyCost, 2),
                'annual_cost'  => $annualCost,
                'status'       => $status,
                'reclaimed_at' => isset($lic['reclaimed_at']) && $lic['reclaimed_at'] !== '' ? (string) $lic['reclaimed_at'] : null,
            ];
        }

        $reclaimedMonthly = round($reclaimedMonthly, 2);
        $pendingMonthly = round($pendingMonthly, 2);
        $totalMonthly = round($reclaimedMonthly + $pendingMonthly, 2);

        $gate = $this->evaluateReclamationGate($case, $reclaimableSkus, $today);

        return [
            'case_id'             => $case->id,
            'employee_email'      => (string) ($case->subject['email'] ?? ''),
            'effective_date'      => $effectiveDate->format('Y-m-d'),
            'evaluated_at'        => $today->format('Y-m-d'),
            'currency'            => $currencyCode,
            'assets'              => $evaluatedAssets,
            'asset_summary'       => [
                'total'                => count($evaluatedAssets),
                'returned'             => count($evaluatedAssets) - $unreturnedCount,
                'unreturned'           => $unreturnedCount,
                'overdue'              => $overdueCount,
                'manager_escalations'  => count($managerEscalations),
                'security_escalations' => count($securityEscalations),
            ],
            'manager_escalations'  => $managerEscalations,
            'security_escalations' => $securityEscalations,
            'licenses'             => $evaluatedLicenses,
            'savings'              => [
                'currency'          => $currencyCode,
                'reclaimed_monthly' => $reclaimedMonthly,
                'reclaimed_annual'  => round($reclaimedMonthly * 12, 2),
                'pending_monthly'   => $pendingMonthly,
                'pending_annual'    => round($pendingMonthly * 12, 2),
                'total_monthly'     => $totalMonthly,
                'total_annual'      => round($totalMonthly * 12, 2),
            ],
            'reclamation_gate' => $gate,
        ];
    }

    /**
     * Build a signed-ready n8n license-reclamation action payload.
     * Strictly enforces: departure case, not cancelled, strictly AFTER effective_date,
     * AND all required approvals granted.
     *
     * @param list<array<string, mixed>> $assignedLicenses
     * @return array<string, mixed>
     */
    public function buildReclamationAction(
        LifecycleCase $case,
        array $assignedLicenses,
        ?DateTimeImmutable $now = null,
        string $currency = 'EUR',
    ): array {
        $report = $this->evaluate($case, [], $assignedLicenses, $now, $currency);
        $gate = $report['reclamation_gate'];

        if (empty($gate['eligible'])) {
            throw new RuntimeException(
                sprintf(
                    'License reclamation blocked for case "%s": %s',
                    $case->id,
                    implode('; ', (array) ($gate['blocked_reasons'] ?? ['gate not satisfied']))
                )
            );
        }

        $skus = [];
        foreach ($report['licenses'] as $lic) {
            if (($lic['status'] ?? '') === self::LICENSE_STATUS_ASSIGNED) {
                $skus[] = (string) $lic['sku'];
            }
        }

        $stepId = 'reclaim-licenses';

        return [
            'action'          => self::N8N_RECLAIM_ACTION,
            'case_id'         => $case->id,
            'step_id'         => $stepId,
            'idempotency_key' => N8nProvisioner::idempotencyKey($case->id, $stepId),
            'payload'         => [
                'case_id'         => $case->id,
                'employee_id'     => (string) ($case->subject['employee_id'] ?? ''),
                'employee_email'  => (string) ($case->subject['email'] ?? ''),
                'effective_date'  => $case->effectiveDate->format('Y-m-d'),
                'licenses'        => $skus,
                'currency'        => $report['currency'],
                'monthly_savings' => $report['savings']['pending_monthly'],
                'annual_savings'  => $report['savings']['pending_annual'],
            ],
        ];
    }

    /**
     * Dispatch a signed n8n `reclaim_licenses` workflow strictly after effective_date + approvals.
     *
     * @param list<array<string, mixed>> $assignedLicenses
     * @return array<string, mixed>
     */
    public function dispatchReclamation(
        LifecycleCase $case,
        array $assignedLicenses,
        N8nProvisioner $provisioner,
        ?DateTimeImmutable $now = null,
        ?EcosystemBridge $bridge = null,
        string $actor = 'system',
        string $currency = 'EUR',
        ?int $timestamp = null,
    ): array {
        $actionPlan = $this->buildReclamationAction($case, $assignedLicenses, $now, $currency);

        $dispatch = $provisioner->trigger(
            caseId: $case->id,
            stepId: (string) $actionPlan['step_id'],
            action: self::N8N_RECLAIM_ACTION,
            payload: (array) $actionPlan['payload'],
            timestamp: $timestamp
        );

        if ($bridge !== null) {
            $bridge->emitSiemEvent(
                eventType: 'onboarding.licenses.reclaimed',
                caseId: $case->id,
                actor: $actor,
                severity: 'info',
                context: [
                    'licenses'        => $actionPlan['payload']['licenses'],
                    'monthly_savings' => $actionPlan['payload']['monthly_savings'],
                    'annual_savings'  => $actionPlan['payload']['annual_savings'],
                    'currency'        => $actionPlan['payload']['currency'],
                    'ok'              => !empty($dispatch['ok']),
                ]
            );
        }

        return [
            'action_plan' => $actionPlan,
            'dispatch'    => $dispatch,
        ];
    }

    /**
     * @param list<string> $reclaimableSkus
     * @return array<string, mixed>
     */
    private function evaluateReclamationGate(LifecycleCase $case, array $reclaimableSkus, DateTimeImmutable $today): array
    {
        $effectiveDate = $case->effectiveDate->setTime(0, 0, 0);
        $afterEffectiveDate = $today > $effectiveDate;
        $approved = $case->hasAllRequiredApprovals();
        $isCancelled = $case->status === LifecycleCase::STATUS_CANCELLED;
        $hasLicenses = $reclaimableSkus !== [];

        $blockedReasons = [];
        if ($isCancelled) {
            $blockedReasons[] = 'Case is cancelled';
        }
        if (!$afterEffectiveDate) {
            $blockedReasons[] = sprintf(
                'Effective date %s has not passed yet (current date: %s)',
                $effectiveDate->format('Y-m-d'),
                $today->format('Y-m-d')
            );
        }
        if (!$approved) {
            $blockedReasons[] = 'Missing required approvals: ' . implode(', ', $case->missingApprovalRoles());
        }
        if (!$hasLicenses) {
            $blockedReasons[] = 'No assigned licenses eligible for reclamation';
        }

        return [
            'eligible'             => $blockedReasons === [],
            'after_effective_date' => $afterEffectiveDate,
            'approved'             => $approved,
            'reclaimable_count'    => count($reclaimableSkus),
            'blocked_reasons'      => $blockedReasons,
        ];
    }
}
