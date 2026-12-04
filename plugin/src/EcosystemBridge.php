<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — Fail-Open GLPI Ecosystem Integration Bridge
 * -------------------------------------------------------------------------
 *
 * Integrates optionally (fail-open) with:
 * - glpi-vault        (one-time burn-after-reading credential handoff)
 * - glpi-approvalflow (manager / IT / DPO approval DAG)
 * - glpi-runbooks     (role-specific operational checklists)
 * - glpi-realtime     (live case & milestone progress push)
 * - glpi-siem-bridge  (NIS2 / ISO-27001 audit event export)
 *
 * @copyright Copyright (C) 2026 0xNath
 * @license   GPL-3.0-or-later https://www.gnu.org/licenses/gpl-3.0.html
 * -------------------------------------------------------------------------
 */

declare(strict_types=1);

namespace GlpiPlugin\Onboarding;

use Throwable;

final class EcosystemBridge
{
    /** @var array<string, callable|null> */
    private array $adapters;

    /** @var list<array<string, mixed>> */
    private array $localAuditLog = [];

    /**
     * @param array<string, callable|null> $adapters Optional injected adapters keyed by plugin name:
     *                                               'vault', 'approvalflow', 'runbooks', 'realtime', 'siem'.
     */
    public function __construct(array $adapters = [])
    {
        $this->adapters = $adapters;
    }

    /**
     * Detect whether a companion GLPI plugin is available (injected adapter or active GLPI plugin).
     */
    public function isAvailable(string $pluginKey): bool
    {
        if (array_key_exists($pluginKey, $this->adapters)) {
            return $this->adapters[$pluginKey] !== null;
        }

        $glpiKey = match ($pluginKey) {
            'vault'        => 'vault',
            'approvalflow' => 'approvalflow',
            'runbooks'     => 'runbooks',
            'realtime'     => 'realtime',
            'siem'         => 'siembridge',
            default        => $pluginKey,
        };

        if (class_exists(\Plugin::class) && method_exists(\Plugin::class, 'isPluginActive')) {
            return (bool) \Plugin::isPluginActive($glpiKey);
        }

        return false;
    }

    /**
     * Return availability status for all 5 companion plugins (for the config UI).
     *
     * @return array<string, bool>
     */
    public function getStatusSummary(): array
    {
        return [
            'glpi-vault'        => $this->isAvailable('vault'),
            'glpi-approvalflow' => $this->isAvailable('approvalflow'),
            'glpi-runbooks'     => $this->isAvailable('runbooks'),
            'glpi-realtime'     => $this->isAvailable('realtime'),
            'glpi-siem-bridge'  => $this->isAvailable('siem'),
        ];
    }

    /**
     * Delegate initial credential generation/handoff to glpi-vault (burn-after-reading).
     * NEVER returns or stores plaintext passwords.
     *
     * @param array<string, mixed> $subject
     * @return array<string, mixed>
     */
    public function createVaultHandoff(string $caseId, string $stepId, array $subject): array
    {
        if (!$this->isAvailable('vault')) {
            return [
                'available' => false,
                'vault_ref' => null,
                'warning'   => 'glpi-vault is not active; perform manual out-of-band credential delivery (zero plaintext stored).',
            ];
        }

        try {
            if (isset($this->adapters['vault']) && is_callable($this->adapters['vault'])) {
                $res = ($this->adapters['vault'])($caseId, $stepId, $subject);
                LifecycleCase::assertNoPlaintextSecrets((array) $res);
                return array_merge(['available' => true], (array) $res);
            }

            if (class_exists('GlpiPlugin\\Vault\\SecretHandoff') && method_exists('GlpiPlugin\\Vault\\SecretHandoff', 'createBurnAfterReading')) {
                $res = \GlpiPlugin\Vault\SecretHandoff::createBurnAfterReading($caseId, $stepId, (string) ($subject['email'] ?? ''));
                LifecycleCase::assertNoPlaintextSecrets((array) $res);
                return array_merge(['available' => true], (array) $res);
            }
        } catch (Throwable $e) {
            return [
                'available' => false,
                'vault_ref' => null,
                'warning'   => 'glpi-vault handoff failed (fail-open): ' . $e->getMessage(),
            ];
        }

        return [
            'available' => false,
            'vault_ref' => null,
            'warning'   => 'glpi-vault adapter unavailable; perform manual out-of-band credential delivery.',
        ];
    }

    /**
     * Submit an approval DAG to glpi-approvalflow; fails open to local manager sign-off.
     *
     * @param list<string>         $requiredRoles
     * @param array<string, mixed> $subject
     * @return array<string, mixed>
     */
    public function requestApproval(
        string $caseId,
        Blueprint $blueprint,
        array $requiredRoles,
        array $subject,
        bool $isEmergency = false,
    ): array {
        if (!$this->isAvailable('approvalflow')) {
            return [
                'mode'         => 'local_fallback',
                'approval_ref' => 'LOCAL-' . $caseId,
                'roles'        => $requiredRoles,
                'warning'      => 'glpi-approvalflow is not active; using local manager/IT sign-off fallback.',
            ];
        }

        try {
            if (isset($this->adapters['approvalflow']) && is_callable($this->adapters['approvalflow'])) {
                $res = ($this->adapters['approvalflow'])($caseId, $blueprint, $requiredRoles, $subject, $isEmergency);
                return array_merge(['mode' => 'approvalflow'], (array) $res);
            }

            if (class_exists('GlpiPlugin\\Approvalflow\\WorkflowEngine') && method_exists('GlpiPlugin\\Approvalflow\\WorkflowEngine', 'start')) {
                $res = \GlpiPlugin\Approvalflow\WorkflowEngine::start($caseId, $requiredRoles, ['emergency' => $isEmergency]);
                return array_merge(['mode' => 'approvalflow'], (array) $res);
            }
        } catch (Throwable $e) {
            return [
                'mode'         => 'local_fallback',
                'approval_ref' => 'LOCAL-' . $caseId,
                'roles'        => $requiredRoles,
                'warning'      => 'glpi-approvalflow error (fail-open to local sign-off): ' . $e->getMessage(),
            ];
        }

        return [
            'mode'         => 'local_fallback',
            'approval_ref' => 'LOCAL-' . $caseId,
            'roles'        => $requiredRoles,
            'warning'      => 'glpi-approvalflow adapter unavailable; using local sign-off fallback.',
        ];
    }

    /**
     * Attach a role operational checklist via glpi-runbooks (fail-open).
     *
     * @param array<string, mixed> $subject
     * @return array<string, mixed>
     */
    public function attachRunbook(string $caseId, string $runbookSlug, array $subject): array
    {
        if (!$this->isAvailable('runbooks')) {
            return [
                'attached'    => false,
                'runbook_ref' => null,
                'warning'     => 'glpi-runbooks is not active; role checklist not attached.',
            ];
        }

        try {
            if (isset($this->adapters['runbooks']) && is_callable($this->adapters['runbooks'])) {
                $res = ($this->adapters['runbooks'])($caseId, $runbookSlug, $subject);
                return array_merge(['attached' => true], (array) $res);
            }

            if (class_exists('GlpiPlugin\\Runbooks\\RunbookAttacher') && method_exists('GlpiPlugin\\Runbooks\\RunbookAttacher', 'attach')) {
                $res = \GlpiPlugin\Runbooks\RunbookAttacher::attach($caseId, $runbookSlug);
                return array_merge(['attached' => true], (array) $res);
            }
        } catch (Throwable $e) {
            return [
                'attached'    => false,
                'runbook_ref' => null,
                'warning'     => 'glpi-runbooks error (fail-open): ' . $e->getMessage(),
            ];
        }

        return [
            'attached'    => false,
            'runbook_ref' => null,
            'warning'     => 'glpi-runbooks adapter unavailable.',
        ];
    }

    /**
     * Push a live progress update via glpi-realtime (fail-open).
     *
     * @param array<string, mixed> $payload
     */
    public function publishRealtime(string $channelEvent, array $payload): bool
    {
        if (!$this->isAvailable('realtime')) {
            return false;
        }

        try {
            if (isset($this->adapters['realtime']) && is_callable($this->adapters['realtime'])) {
                ($this->adapters['realtime'])($channelEvent, $payload);
                return true;
            }

            if (class_exists('GlpiPlugin\\Realtime\\Publisher') && method_exists('GlpiPlugin\\Realtime\\Publisher', 'publish')) {
                \GlpiPlugin\Realtime\Publisher::publish($channelEvent, $payload);
                return true;
            }
        } catch (Throwable) {
            return false;
        }

        return false;
    }

    /**
     * Emit a structured NIS2 / ISO-27001 audit event to glpi-siem-bridge (fail-open)
     * and always record it in the local audit buffer.
     *
     * @param array<string, mixed> $context
     * @return array<string, mixed>
     */
    public function emitSiemEvent(
        string $eventType,
        string $caseId,
        string $actor,
        string $severity = 'info',
        array $context = [],
    ): array {
        LifecycleCase::assertNoPlaintextSecrets($context);

        $event = [
            'event_type' => $eventType,
            'case_id'    => $caseId,
            'actor'      => $actor,
            'severity'   => $severity,
            'compliance' => ['NIS2', 'ISO-27001'],
            'timestamp'  => gmdate('c'),
            'context'    => $context,
            'siem_sent'  => false,
        ];

        if ($this->isAvailable('siem')) {
            try {
                if (isset($this->adapters['siem']) && is_callable($this->adapters['siem'])) {
                    ($this->adapters['siem'])($event);
                    $event['siem_sent'] = true;
                } elseif (class_exists('GlpiPlugin\\Siembridge\\EventEmitter') && method_exists('GlpiPlugin\\Siembridge\\EventEmitter', 'emit')) {
                    \GlpiPlugin\Siembridge\EventEmitter::emit($event);
                    $event['siem_sent'] = true;
                }
            } catch (Throwable) {
                $event['siem_sent'] = false;
            }
        }

        $this->localAuditLog[] = $event;

        return $event;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function getLocalAuditLog(): array
    {
        return $this->localAuditLog;
    }
}
