<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — Plugin configuration & GLPI 11/12 compatibility helpers
 * -------------------------------------------------------------------------
 *
 * @copyright Copyright (C) 2026 0xNath
 * @license   GPL-3.0-or-later https://www.gnu.org/licenses/gpl-3.0.html
 * -------------------------------------------------------------------------
 */

declare(strict_types=1);

namespace GlpiPlugin\Onboarding;

final class Config
{
    public const CONTEXT = 'plugin:onboarding';

    /**
     * Configuration keys registered in Hooks::SECURED_CONFIGS.
     * GLPI encrypts these values at rest and never exposes them in plain exports.
     */
    public const SECURED_KEYS = [
        'n8n_hmac_secret',
        'hr_webhook_secret',
        'preboarding_hmac_secret',
    ];

    /**
     * @return array<string, mixed>
     */
    public static function defaults(): array
    {
        return [
            'n8n_webhook_url'         => '',
            'n8n_hmac_secret'         => '',
            'n8n_allow_local_dev'     => 0,
            'n8n_timeout_seconds'     => 10,
            'hr_webhook_secret'       => '',
            'preboarding_hmac_secret' => '',
            'hr_replay_window_sec'    => 300,
            'default_entity_id'       => 0,
            'require_vault_handoff'   => 1,
        ];
    }

    /**
     * Read plugin configuration merged with safe defaults.
     *
     * @return array<string, mixed>
     */
    public static function getAll(): array
    {
        $stored = [];
        if (class_exists(\Config::class) && method_exists(\Config::class, 'getConfigurationValues')) {
            $values = \Config::getConfigurationValues(self::CONTEXT);
            if (is_array($values)) {
                $stored = $values;
            }
        }

        // GLPI encrypts SECURED_CONFIGS at rest via GLPIKey and returns ciphertext from
        // Config::getConfigurationValues(). Decrypt secured keys transparently on read.
        if (class_exists(\GLPIKey::class)) {
            $glpiKey = new \GLPIKey();
            if (method_exists($glpiKey, 'decrypt')) {
                foreach (self::SECURED_KEYS as $securedKey) {
                    if (!isset($stored[$securedKey]) || !is_string($stored[$securedKey]) || $stored[$securedKey] === '') {
                        continue;
                    }
                    try {
                        $decrypted = $glpiKey->decrypt($stored[$securedKey]);
                        if (is_string($decrypted) && $decrypted !== '') {
                            $stored[$securedKey] = $decrypted;
                        }
                    } catch (\Throwable) {
                        // Preserve stored value if not encrypted with GLPIKey (e.g. legacy/test value).
                    }
                }
            }
        }

        return array_merge(self::defaults(), $stored);
    }

    /**
     * Save sanitized configuration values. Empty secured secrets preserve existing stored values.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public static function save(array $input): array
    {
        $current = self::getAll();
        $allowed = array_keys(self::defaults());
        $toPersist = [];

        foreach ($allowed as $key) {
            if (!array_key_exists($key, $input)) {
                continue;
            }

            if (in_array($key, self::SECURED_KEYS, true)) {
                $val = trim((string) $input[$key]);
                if ($val !== '') {
                    $toPersist[$key] = $val;
                }
                continue;
            }

            if (in_array($key, ['n8n_allow_local_dev', 'require_vault_handoff'], true)) {
                $toPersist[$key] = !empty($input[$key]) ? 1 : 0;
                continue;
            }

            if (in_array($key, ['n8n_timeout_seconds', 'hr_replay_window_sec', 'default_entity_id'], true)) {
                $intVal = (int) $input[$key];
                if ($key === 'n8n_timeout_seconds') {
                    $intVal = max(2, min(60, $intVal));
                } elseif ($key === 'hr_replay_window_sec') {
                    $intVal = max(30, min(900, $intVal));
                } else {
                    $intVal = max(0, $intVal);
                }
                $toPersist[$key] = $intVal;
                continue;
            }

            $toPersist[$key] = trim((string) $input[$key]);
        }

        if ($toPersist !== [] && class_exists(\Config::class) && method_exists(\Config::class, 'setConfigurationValues')) {
            \Config::setConfigurationValues(self::CONTEXT, $toPersist);
        }

        return array_merge($current, $toPersist);
    }

    /**
     * Return a GLPI 11/12 safe CSRF token without triggering deprecation fatals.
     */
    public static function getCsrfToken(): string
    {
        if (class_exists(\Session::class) && method_exists(\Session::class, 'getNewCSRFToken')) {
            // Suppress E_USER_DEPRECATED on GLPI 12 where CSRF is handled by middleware.
            $token = @\Session::getNewCSRFToken();
            if (is_string($token) && $token !== '') {
                return $token;
            }
        }

        return '';
    }

    /**
     * Guarded CSRF validation for GLPI 11 (and safe no-op when GLPI 12 middleware handles it).
     *
     * @param array<string, mixed> $postData
     */
    public static function verifyCsrf(array $postData): bool
    {
        // In GLPI 12+, CheckCsrfListener middleware enforces CSRF on POST requests
        // and Session::checkCSRF() is deprecated.
        if (defined('GLPI_VERSION') && version_compare((string) GLPI_VERSION, '12.0.0', '>=')) {
            return true;
        }

        if (class_exists(\Session::class) && method_exists(\Session::class, 'checkCSRF')) {
            @\Session::checkCSRF($postData);
            return true;
        }

        return true;
    }
}
