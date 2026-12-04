<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — Inbound HRIS Webhook Receiver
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
use JsonException;

final class HrWebhookReceiver
{
    public const DEFAULT_REPLAY_WINDOW = 300;

    /** @var array<string, int> */
    private array $seenEventIds = [];

    public function __construct(
        private readonly string $webhookSecret,
        private readonly int $replayWindowSeconds = self::DEFAULT_REPLAY_WINDOW,
    ) {
        if (trim($this->webhookSecret) === '') {
            throw new InvalidArgumentException('HR webhook secret must not be empty.');
        }
    }

    /**
     * Compute expected HMAC-SHA256 signature for an inbound HR webhook.
     */
    public static function computeSignature(string $secret, int $timestamp, string $rawBody): string
    {
        return 'sha256=' . hash_hmac('sha256', $timestamp . '.' . $rawBody, $secret);
    }

    /**
     * Verify HMAC-SHA256 signature in constant time and check anti-replay timestamp window.
     */
    public function verifySignatureAndReplay(
        string $rawBody,
        string $signatureHeader,
        int $timestamp,
        ?int $now = null,
    ): bool {
        $currentTime = $now ?? time();
        if (abs($currentTime - $timestamp) > $this->replayWindowSeconds) {
            return false;
        }

        $provided = trim($signatureHeader);
        if ($provided === '') {
            return false;
        }

        $expectedFull = self::computeSignature($this->webhookSecret, $timestamp, $rawBody);
        $expectedRaw = substr($expectedFull, strlen('sha256='));

        if (str_starts_with(strtolower($provided), 'sha256=')) {
            return hash_equals($expectedFull, strtolower($provided));
        }

        return hash_equals($expectedRaw, strtolower($provided));
    }

    /**
     * Authenticate, validate, deduplicate, and normalize an inbound HRIS webhook payload
     * (Workday, Lucca, BambooHR, or generic JSON).
     *
     * @return array<string, mixed>
     */
    public function handle(
        string $rawBody,
        string $signatureHeader,
        int $timestamp,
        string $source = 'generic',
        ?int $now = null,
    ): array {
        if (!$this->verifySignatureAndReplay($rawBody, $signatureHeader, $timestamp, $now)) {
            throw new InvalidArgumentException('Invalid HR webhook signature or timestamp outside replay window.');
        }

        try {
            $decoded = json_decode($rawBody, true, 32, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new InvalidArgumentException('Malformed JSON payload: ' . $e->getMessage(), 0, $e);
        }

        if (!is_array($decoded)) {
            throw new InvalidArgumentException('HR webhook JSON root must be an object.');
        }

        LifecycleCase::assertNoPlaintextSecrets($decoded);

        $normalized = match (strtolower(trim($source))) {
            'workday'  => $this->normalizeWorkday($decoded),
            'lucca'    => $this->normalizeLucca($decoded),
            'bamboohr' => $this->normalizeBambooHr($decoded),
            default    => $this->normalizeGeneric($decoded),
        };

        $this->validateNormalized($normalized);

        $eventId = (string) $normalized['event_id'];
        $currentTime = $now ?? time();
        $this->pruneSeen($currentTime);

        if (isset($this->seenEventIds[$eventId])) {
            throw new InvalidArgumentException(sprintf('Duplicate HR webhook event_id "%s" (replay rejected).', $eventId));
        }
        $this->seenEventIds[$eventId] = $currentTime;

        return $normalized;
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    private function normalizeWorkday(array $data): array
    {
        $worker = is_array($data['worker'] ?? null) ? $data['worker'] : [];
        $eventType = strtolower((string) ($data['event_type'] ?? ''));

        return [
            'source'         => 'workday',
            'event_id'       => (string) ($data['event_id'] ?? $data['transaction_id'] ?? ''),
            'case_type'      => match ($eventType) {
                'hire', 'onboarding', 'arrival'        => Blueprint::TYPE_ARRIVAL,
                'termination', 'offboarding', 'departure' => Blueprint::TYPE_DEPARTURE,
                'transfer', 'promotion', 'mobility'    => Blueprint::TYPE_MOBILITY,
                default                                => $eventType,
            },
            'employee_id'    => (string) ($worker['worker_id'] ?? ''),
            'full_name'      => trim((string) ($worker['legal_name'] ?? '')),
            'email'          => trim((string) ($worker['work_email'] ?? '')),
            'job_role'       => trim((string) ($worker['business_title'] ?? '*')),
            'department'     => trim((string) ($worker['supervisory_org'] ?? '*')),
            'contract_type'  => strtolower(trim((string) ($worker['worker_type'] ?? 'permanent'))),
            'manager_email'  => trim((string) ($worker['manager_email'] ?? '')),
            'effective_date' => trim((string) ($data['effective_date'] ?? '')),
            'emergency'      => !empty($data['immediate_revocation']),
        ];
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    private function normalizeLucca(array $data): array
    {
        $user = is_array($data['collaborator'] ?? null) ? $data['collaborator'] : [];
        $action = strtolower((string) ($data['action'] ?? ''));

        $firstName = trim((string) ($user['firstName'] ?? ''));
        $lastName = trim((string) ($user['lastName'] ?? ''));
        $fullName = trim($firstName . ' ' . $lastName);

        return [
            'source'         => 'lucca',
            'event_id'       => (string) ($data['id'] ?? ''),
            'case_type'      => match ($action) {
                'contract.created', 'arrival'    => Blueprint::TYPE_ARRIVAL,
                'contract.ended', 'departure'    => Blueprint::TYPE_DEPARTURE,
                'contract.amended', 'mobility'   => Blueprint::TYPE_MOBILITY,
                default                          => $action,
            },
            'employee_id'    => (string) ($user['employeeNumber'] ?? ''),
            'full_name'      => $fullName,
            'email'          => trim((string) ($user['mail'] ?? '')),
            'job_role'       => trim((string) ($user['jobTitle'] ?? '*')),
            'department'     => trim((string) ($user['department'] ?? '*')),
            'contract_type'  => strtolower(trim((string) ($user['contractType'] ?? 'permanent'))),
            'manager_email'  => trim((string) ($user['managerMail'] ?? '')),
            'effective_date' => trim((string) ($data['effectiveDate'] ?? '')),
            'emergency'      => !empty($data['urgent']),
        ];
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    private function normalizeBambooHr(array $data): array
    {
        $emp = is_array($data['employee'] ?? null) ? $data['employee'] : [];
        $trigger = strtolower((string) ($data['trigger'] ?? ''));

        return [
            'source'         => 'bamboohr',
            'event_id'       => (string) ($data['webhook_id'] ?? ''),
            'case_type'      => match ($trigger) {
                'employee.hired', 'arrival'       => Blueprint::TYPE_ARRIVAL,
                'employee.terminated', 'departure' => Blueprint::TYPE_DEPARTURE,
                'employee.transferred', 'mobility' => Blueprint::TYPE_MOBILITY,
                default                           => $trigger,
            },
            'employee_id'    => (string) ($emp['id'] ?? ''),
            'full_name'      => trim((string) ($emp['displayName'] ?? '')),
            'email'          => trim((string) ($emp['workEmail'] ?? '')),
            'job_role'       => trim((string) ($emp['jobTitle'] ?? '*')),
            'department'     => trim((string) ($emp['department'] ?? '*')),
            'contract_type'  => strtolower(trim((string) ($emp['employmentStatus'] ?? 'permanent'))),
            'manager_email'  => trim((string) ($emp['supervisorEmail'] ?? '')),
            'effective_date' => trim((string) ($data['effective_date'] ?? '')),
            'emergency'      => !empty($data['emergency']),
        ];
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    private function normalizeGeneric(array $data): array
    {
        return [
            'source'         => 'generic',
            'event_id'       => trim((string) ($data['event_id'] ?? '')),
            'case_type'      => strtolower(trim((string) ($data['case_type'] ?? ''))),
            'employee_id'    => trim((string) ($data['employee_id'] ?? '')),
            'full_name'      => trim((string) ($data['full_name'] ?? '')),
            'email'          => trim((string) ($data['email'] ?? '')),
            'job_role'       => trim((string) ($data['job_role'] ?? '*')),
            'department'     => trim((string) ($data['department'] ?? '*')),
            'contract_type'  => strtolower(trim((string) ($data['contract_type'] ?? 'permanent'))),
            'manager_email'  => trim((string) ($data['manager_email'] ?? '')),
            'effective_date' => trim((string) ($data['effective_date'] ?? '')),
            'emergency'      => !empty($data['emergency']),
        ];
    }

    /**
     * @param array<string, mixed> $event
     */
    private function validateNormalized(array $event): void
    {
        if (trim((string) ($event['event_id'] ?? '')) === '') {
            throw new InvalidArgumentException('HR webhook payload missing required event_id.');
        }

        if (!in_array($event['case_type'] ?? '', Blueprint::VALID_TYPES, true)) {
            throw new InvalidArgumentException(sprintf('Invalid HR webhook case_type "%s".', (string) ($event['case_type'] ?? '')));
        }

        if (trim((string) ($event['full_name'] ?? '')) === '') {
            throw new InvalidArgumentException('HR webhook payload missing required full_name.');
        }

        $email = (string) ($event['email'] ?? '');
        if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            throw new InvalidArgumentException('HR webhook payload contains an invalid email address.');
        }

        $dateStr = (string) ($event['effective_date'] ?? '');
        $parsed = DateTimeImmutable::createFromFormat('!Y-m-d', $dateStr);
        if ($parsed === false || $parsed->format('Y-m-d') !== $dateStr) {
            throw new InvalidArgumentException('HR webhook effective_date must be a valid YYYY-MM-DD date.');
        }
    }

    private function pruneSeen(int $now): void
    {
        foreach ($this->seenEventIds as $id => $ts) {
            if (($now - $ts) > $this->replayWindowSeconds) {
                unset($this->seenEventIds[$id]);
            }
        }
    }
}
