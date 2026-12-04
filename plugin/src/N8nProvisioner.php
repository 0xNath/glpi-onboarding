<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — Signed Outbound n8n Provisioning Adapter
 * -------------------------------------------------------------------------
 *
 * @copyright Copyright (C) 2026 0xNath
 * @license   GPL-3.0-or-later https://www.gnu.org/licenses/gpl-3.0.html
 * -------------------------------------------------------------------------
 */

declare(strict_types=1);

namespace GlpiPlugin\Onboarding;

use InvalidArgumentException;
use JsonException;

final class N8nProvisioner
{
    public const ALLOWED_ACTIONS = [
        'create_ad_user',
        'assign_licenses',
        'disable_ad_user',
        'revoke_sessions',
        'transfer_groups',
        'reclaim_licenses',
    ];

    /** @var callable(string, array<string, string>, string, int): array{ok: bool, status_code: int, body?: string, error?: string} */
    private $httpTransport;

    /** @var callable(string): list<string> */
    private $dnsResolver;

    /**
     * @param callable|null $httpTransport Optional custom HTTP transport for testing.
     * @param callable|null $dnsResolver   Optional DNS resolver returning IP strings for SSRF tests.
     */
    public function __construct(
        private readonly string $webhookUrl,
        private readonly string $hmacSecret,
        private readonly bool $allowLocalDev = false,
        private readonly int $timeoutSeconds = 10,
        ?callable $httpTransport = null,
        ?callable $dnsResolver = null,
    ) {
        if (trim($this->hmacSecret) === '') {
            throw new InvalidArgumentException('n8n HMAC secret must not be empty.');
        }

        $this->dnsResolver = $dnsResolver ?? [self::class, 'defaultDnsResolver'];
        self::validateWebhookUrl($this->webhookUrl, $this->allowLocalDev, $this->dnsResolver);
        $this->httpTransport = $httpTransport ?? [self::class, 'defaultHttpTransport'];
    }

    /**
     * Validate outbound webhook URL against SSRF attacks.
     *
     * - Forbids non-HTTP(S) schemes (file://, gopher://, ftp://, php://, data://, etc.).
     * - Requires https:// in production; allows http:// ONLY for loopback when $allowLocalDev is true.
     * - Blocks RFC1918 private IPs, loopback, link-local / cloud metadata (169.254.0.0/16),
     *   CGNAT (100.64.0.0/10), multicast, and unspecified addresses.
     *
     * @param callable(string): list<string>|null $dnsResolver
     */
    public static function validateWebhookUrl(
        string $url,
        bool $allowLocalDev = false,
        ?callable $dnsResolver = null,
    ): void {
        $trimmed = trim($url);
        if ($trimmed === '') {
            throw new InvalidArgumentException('Webhook URL cannot be empty.');
        }

        $parts = parse_url($trimmed);
        if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
            throw new InvalidArgumentException('Webhook URL must be a valid absolute URL.');
        }

        $scheme = strtolower((string) $parts['scheme']);
        if (!in_array($scheme, ['https', 'http'], true)) {
            throw new InvalidArgumentException(sprintf('Disallowed webhook URL scheme "%s".', $scheme));
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new InvalidArgumentException('Webhook URL must not embed credentials.');
        }

        $host = strtolower(trim((string) $parts['host'], '[]'));
        if ($host === '') {
            throw new InvalidArgumentException('Webhook URL host is empty.');
        }

        $isLoopbackHost = in_array($host, ['localhost', '127.0.0.1', '::1'], true);
        if ($scheme === 'http' && !($allowLocalDev && $isLoopbackHost)) {
            throw new InvalidArgumentException('Webhook URL must use HTTPS (HTTP is only permitted for loopback in local dev mode).');
        }

        $resolver = $dnsResolver ?? [self::class, 'defaultDnsResolver'];
        $ips = filter_var($host, FILTER_VALIDATE_IP) !== false
            ? [$host]
            : $resolver($host);

        if ($ips === []) {
            if ($allowLocalDev && $isLoopbackHost) {
                $ips = ['127.0.0.1'];
            } else {
                throw new InvalidArgumentException(sprintf('Could not resolve webhook host "%s".', $host));
            }
        }

        foreach ($ips as $ip) {
            if (self::isCloudMetadataOrLinkLocal($ip)) {
                throw new InvalidArgumentException(sprintf('SSRF guard blocked link-local / metadata IP "%s".', $ip));
            }
            if (self::isLoopbackIp($ip)) {
                if (!$allowLocalDev) {
                    throw new InvalidArgumentException(sprintf('SSRF guard blocked loopback IP "%s".', $ip));
                }
                continue;
            }
            if (!self::isPublicRoutableIp($ip)) {
                throw new InvalidArgumentException(sprintf('SSRF guard blocked private or reserved IP "%s".', $ip));
            }
        }
    }

    /**
     * Build deterministic idempotency key (`case_id:step_id`).
     */
    public static function idempotencyKey(string $caseId, string $stepId): string
    {
        return trim($caseId) . ':' . trim($stepId);
    }

    /**
     * Compute HMAC-SHA256 signature over `timestamp.idempotency_key.body`.
     */
    public static function sign(string $secret, int $timestamp, string $idempotencyKey, string $body): string
    {
        $signingInput = $timestamp . '.' . $idempotencyKey . '.' . $body;
        return 'sha256=' . hash_hmac('sha256', $signingInput, $secret);
    }

    /**
     * Trigger an allowlisted n8n provisioning workflow with HMAC-SHA256 signature,
     * anti-replay timestamp, and idempotency key.
     *
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function trigger(
        string $caseId,
        string $stepId,
        string $action,
        array $payload,
        ?int $timestamp = null,
    ): array {
        if (!in_array($action, self::ALLOWED_ACTIONS, true)) {
            throw new InvalidArgumentException(sprintf('Disallowed n8n action "%s".', $action));
        }

        LifecycleCase::assertNoPlaintextSecrets($payload);

        $idempotencyKey = self::idempotencyKey($caseId, $stepId);
        $ts = $timestamp ?? time();

        $envelope = [
            'action'          => $action,
            'case_id'         => $caseId,
            'step_id'         => $stepId,
            'idempotency_key' => $idempotencyKey,
            'timestamp'       => $ts,
            'payload'         => $payload,
        ];

        try {
            $body = json_encode($envelope, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (JsonException $e) {
            throw new InvalidArgumentException('Failed to encode n8n payload: ' . $e->getMessage(), 0, $e);
        }

        $signature = self::sign($this->hmacSecret, $ts, $idempotencyKey, $body);
        $headers = [
            'Content-Type'                     => 'application/json',
            'X-GLPI-Onboarding-Action'         => $action,
            'X-GLPI-Onboarding-Idempotency-Key' => $idempotencyKey,
            'X-GLPI-Onboarding-Timestamp'      => (string) $ts,
            'X-GLPI-Onboarding-Signature'      => $signature,
        ];

        $response = ($this->httpTransport)($this->webhookUrl, $headers, $body, $this->timeoutSeconds);

        return [
            'ok'              => !empty($response['ok']),
            'status_code'     => (int) ($response['status_code'] ?? 0),
            'action'          => $action,
            'idempotency_key' => $idempotencyKey,
            'timestamp'       => $ts,
            'signature'       => $signature,
            'body'            => $response['body'] ?? '',
            'error'           => $response['error'] ?? null,
        ];
    }

    /**
     * @return list<string>
     */
    private static function defaultDnsResolver(string $host): array
    {
        $ips = [];
        $recordsA = @dns_get_record($host, DNS_A);
        if (is_array($recordsA)) {
            foreach ($recordsA as $rec) {
                if (!empty($rec['ip'])) {
                    $ips[] = (string) $rec['ip'];
                }
            }
        }
        $recordsAAAA = @dns_get_record($host, DNS_AAAA);
        if (is_array($recordsAAAA)) {
            foreach ($recordsAAAA as $rec) {
                if (!empty($rec['ipv6'])) {
                    $ips[] = (string) $rec['ipv6'];
                }
            }
        }

        if ($ips === []) {
            $fallback = gethostbynamel($host);
            if (is_array($fallback)) {
                $ips = $fallback;
            }
        }

        return array_values(array_unique($ips));
    }

    private static function isLoopbackIp(string $ip): bool
    {
        if ($ip === '::1') {
            return true;
        }

        return str_starts_with($ip, '127.');
    }

    private static function isCloudMetadataOrLinkLocal(string $ip): bool
    {
        if (str_starts_with($ip, '169.254.')) {
            return true;
        }
        $lower = strtolower($ip);
        if (str_starts_with($lower, 'fe80:') || str_starts_with($lower, 'fe9') || str_starts_with($lower, 'fea') || str_starts_with($lower, 'feb')) {
            return true;
        }

        return false;
    }

    private static function isPublicRoutableIp(string $ip): bool
    {
        // Reject RFC1918, reserved, multicast, and CGNAT (100.64.0.0/10).
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            $long = ip2long($ip);
            if ($long === false) {
                return false;
            }
            // CGNAT 100.64.0.0/10 (RFC 6598)
            $cgnatStart = ip2long('100.64.0.0');
            $cgnatEnd = ip2long('100.127.255.255');
            if ($long >= $cgnatStart && $long <= $cgnatEnd) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<string, string> $headers
     * @return array{ok: bool, status_code: int, body?: string, error?: string}
     */
    private static function defaultHttpTransport(string $url, array $headers, string $body, int $timeout): array
    {
        if (!function_exists('curl_init')) {
            return ['ok' => false, 'status_code' => 0, 'error' => 'cURL extension is not available.'];
        }

        $headerLines = [];
        foreach ($headers as $k => $v) {
            $headerLines[] = $k . ': ' . $v;
        }

        $ch = curl_init($url);
        if ($ch === false) {
            return ['ok' => false, 'status_code' => 0, 'error' => 'Unable to initialize cURL handle.'];
        }

        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $body,
            CURLOPT_HTTPHEADER     => $headerLines,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => $timeout,
            CURLOPT_CONNECTTIMEOUT => min(5, $timeout),
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS      => CURLPROTO_HTTPS | CURLPROTO_HTTP,
        ]);

        $respBody = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err = curl_error($ch);
        curl_close($ch);

        if ($respBody === false) {
            return ['ok' => false, 'status_code' => $status, 'error' => $err !== '' ? $err : 'HTTP request failed'];
        }

        return [
            'ok'          => $status >= 200 && $status < 300,
            'status_code' => $status,
            'body'        => (string) $respBody,
            'error'       => $status >= 200 && $status < 300 ? null : sprintf('HTTP %d', $status),
        ];
    }
}
