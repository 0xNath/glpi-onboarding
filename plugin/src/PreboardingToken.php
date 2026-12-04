<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — Stateless HMAC-Signed Pre-Boarding Self-Service Token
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

final class PreboardingToken
{
    public const TOKEN_VERSION       = 1;
    public const DEFAULT_TTL_SECONDS = 604800;  // 7 days
    public const MIN_TTL_SECONDS     = 300;     // 5 minutes
    public const MAX_TTL_SECONDS     = 2592000; // 30 days

    public const ALLOWED_KEYBOARD_LAYOUTS = [
        'AZERTY',
        'QWERTY',
        'QWERTZ',
        'BEPO',
    ];

    public const ALLOWED_EQUIPMENT_CHOICES = [
        'laptop-linux',
        'laptop-macos',
        'laptop-windows',
        'workstation-dev',
    ];

    /**
     * Generate a stateless HMAC-SHA256 signed pre-boarding token for an incoming hire
     * before Day 1 (no GLPI account required).
     *
     * @param array<string, mixed> $meta Optional non-secret display metadata (e.g. full_name, effective_date).
     */
    public static function generate(
        string $caseId,
        string $employeeEmail,
        string $secret,
        int $ttlSeconds = self::DEFAULT_TTL_SECONDS,
        ?int $now = null,
        array $meta = [],
    ): string {
        $cleanCaseId = trim($caseId);
        $cleanEmail = trim($employeeEmail);
        $cleanSecret = trim($secret);

        if ($cleanCaseId === '') {
            throw new InvalidArgumentException('Pre-boarding token case_id cannot be empty.');
        }
        if ($cleanEmail === '' || !filter_var($cleanEmail, FILTER_VALIDATE_EMAIL)) {
            throw new InvalidArgumentException('Pre-boarding token requires a valid employee email.');
        }
        if ($cleanSecret === '') {
            throw new InvalidArgumentException('Pre-boarding HMAC secret cannot be empty.');
        }
        if ($ttlSeconds < self::MIN_TTL_SECONDS || $ttlSeconds > self::MAX_TTL_SECONDS) {
            throw new InvalidArgumentException(
                sprintf('Pre-boarding token TTL must be between %d and %d seconds.', self::MIN_TTL_SECONDS, self::MAX_TTL_SECONDS)
            );
        }

        LifecycleCase::assertNoPlaintextSecrets($meta);

        $issuedAt = $now ?? time();
        $claims = [
            'v'       => self::TOKEN_VERSION,
            'case_id' => $cleanCaseId,
            'email'   => $cleanEmail,
            'iat'     => $issuedAt,
            'exp'     => $issuedAt + $ttlSeconds,
            'meta'    => $meta,
        ];

        try {
            $json = json_encode($claims, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (JsonException $e) {
            throw new InvalidArgumentException('Failed to encode pre-boarding token claims: ' . $e->getMessage(), 0, $e);
        }

        $encodedPayload = self::base64UrlEncode($json);
        $rawSig = hash_hmac('sha256', $encodedPayload, $cleanSecret, true);
        $encodedSig = self::base64UrlEncode($rawSig);

        return $encodedPayload . '.' . $encodedSig;
    }

    /**
     * Verify a pre-boarding token's HMAC-SHA256 signature (constant-time `hash_equals`)
     * and expiry window, returning the verified claims.
     *
     * @return array<string, mixed>
     */
    public static function verify(string $token, string $secret, ?int $now = null): array
    {
        $cleanToken = trim($token);
        $cleanSecret = trim($secret);

        if ($cleanSecret === '') {
            throw new InvalidArgumentException('Pre-boarding HMAC secret cannot be empty.');
        }

        $parts = explode('.', $cleanToken);
        if (count($parts) !== 2 || $parts[0] === '' || $parts[1] === '') {
            throw new InvalidArgumentException('Malformed pre-boarding token.');
        }

        [$encodedPayload, $providedSig] = $parts;
        $expectedSig = self::base64UrlEncode(hash_hmac('sha256', $encodedPayload, $cleanSecret, true));

        if (!hash_equals($expectedSig, $providedSig)) {
            throw new InvalidArgumentException('Invalid pre-boarding token signature.');
        }

        $json = self::base64UrlDecode($encodedPayload);
        if ($json === null) {
            throw new InvalidArgumentException('Malformed pre-boarding token payload encoding.');
        }

        try {
            $claims = json_decode($json, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new InvalidArgumentException('Malformed pre-boarding token JSON.', 0, $e);
        }

        if (!is_array($claims) || ($claims['v'] ?? null) !== self::TOKEN_VERSION) {
            throw new InvalidArgumentException('Unsupported pre-boarding token version.');
        }

        $caseId = trim((string) ($claims['case_id'] ?? ''));
        $email = trim((string) ($claims['email'] ?? ''));
        $iat = (int) ($claims['iat'] ?? 0);
        $exp = (int) ($claims['exp'] ?? 0);

        if ($caseId === '' || $email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || $iat <= 0 || $exp <= $iat) {
            throw new InvalidArgumentException('Pre-boarding token missing required claims.');
        }

        $currentTime = $now ?? time();
        if ($currentTime > $exp) {
            throw new InvalidArgumentException('Pre-boarding link has expired.');
        }
        if ($currentTime < ($iat - 60)) {
            throw new InvalidArgumentException('Pre-boarding token is not yet valid.');
        }

        return [
            'v'       => self::TOKEN_VERSION,
            'case_id' => $caseId,
            'email'   => $email,
            'iat'     => $iat,
            'exp'     => $exp,
            'meta'    => is_array($claims['meta'] ?? null) ? $claims['meta'] : [],
        ];
    }

    /**
     * Build the public pre-boarding self-service URL.
     */
    public static function buildUrl(string $glpiBaseUrl, string $token): string
    {
        $base = rtrim(trim($glpiBaseUrl), '/');
        return $base . '/plugins/onboarding/front/preboarding.php?token=' . rawurlencode($token);
    }

    /**
     * Validate and normalize an incoming hire's pre-boarding self-service submission.
     *
     * @param array<string, mixed> $input
     * @return array<string, string>
     */
    public static function validateSubmission(array $input): array
    {
        LifecycleCase::assertNoPlaintextSecrets($input);

        $displayName = trim((string) ($input['preferred_display_name'] ?? ''));
        $displayName = preg_replace('/\s+/', ' ', $displayName) ?? $displayName;
        if (mb_strlen($displayName) < 2 || mb_strlen($displayName) > 120) {
            throw new InvalidArgumentException('Preferred display name must be between 2 and 120 characters.');
        }

        $shippingAddress = trim((string) ($input['shipping_address'] ?? ''));
        if (mb_strlen($shippingAddress) < 5 || mb_strlen($shippingAddress) > 500) {
            throw new InvalidArgumentException('Shipping address must be between 5 and 500 characters.');
        }

        $keyboard = strtoupper(trim((string) ($input['keyboard_layout'] ?? '')));
        if (!in_array($keyboard, self::ALLOWED_KEYBOARD_LAYOUTS, true)) {
            throw new InvalidArgumentException(
                sprintf('Keyboard layout must be one of: %s.', implode(', ', self::ALLOWED_KEYBOARD_LAYOUTS))
            );
        }

        $equipment = strtolower(trim((string) ($input['equipment_choice'] ?? '')));
        if (!in_array($equipment, self::ALLOWED_EQUIPMENT_CHOICES, true)) {
            throw new InvalidArgumentException(
                sprintf('Equipment choice must be one of: %s.', implode(', ', self::ALLOWED_EQUIPMENT_CHOICES))
            );
        }

        return [
            'preferred_display_name' => $displayName,
            'shipping_address'       => $shippingAddress,
            'keyboard_layout'        => $keyboard,
            'equipment_choice'       => $equipment,
        ];
    }

    private static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    private static function base64UrlDecode(string $data): ?string
    {
        $remainder = strlen($data) % 4;
        if ($remainder > 0) {
            $data .= str_repeat('=', 4 - $remainder);
        }
        $decoded = base64_decode(strtr($data, '-_', '+/'), true);

        return is_string($decoded) ? $decoded : null;
    }
}
