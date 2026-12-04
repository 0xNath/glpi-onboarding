<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — Native GLPI Menu & Access Control Entry
 * -------------------------------------------------------------------------
 *
 * @copyright Copyright (C) 2026 0xNath
 * @license   GPL-3.0-or-later https://www.gnu.org/licenses/gpl-3.0.html
 * -------------------------------------------------------------------------
 */

declare(strict_types=1);

namespace GlpiPlugin\Onboarding;

/**
 * Menu and permission facade for GLPI 11 & 12.
 *
 * IMPORTANT (GLPI 12 runtime rule):
 * Never redeclare `$rightname` on CommonDBTM/CommonGLPI subclasses.
 * Override canView() and canCreate() directly instead.
 */
if (class_exists(\CommonGLPI::class)) {
    class OnboardingMenu extends \CommonGLPI
    {
        public static function getTypeName($nb = 0): string
        {
            return 'HR Lifecycle';
        }

        public static function canView(): bool
        {
            if (class_exists(\Session::class) && method_exists(\Session::class, 'haveRight')) {
                return \Session::haveRight('config', READ)
                    || \Session::haveRight('ticket', READ);
            }

            return true;
        }

        public static function canCreate(): bool
        {
            if (class_exists(\Session::class) && method_exists(\Session::class, 'haveRight')) {
                return \Session::haveRight('config', UPDATE)
                    || \Session::haveRight('ticket', CREATE);
            }

            return true;
        }

        public static function getMenuName(): string
        {
            return 'HR Onboarding';
        }

        /**
         * @return array<string, mixed>
         */
        public static function getMenuContent(): array
        {
            $base = '/plugins/onboarding';

            return [
                'title' => self::getMenuName(),
                'page'  => $base . '/front/cases.php',
                'icon'  => 'ti ti-user-check',
                'links' => [
                    'search' => $base . '/front/cases.php',
                    'config' => $base . '/front/config.form.php',
                ],
            ];
        }
    }
} else {
    /**
     * Standalone fallback when loaded outside a full GLPI runtime (e.g. unit tests).
     */
    class OnboardingMenu
    {
        public static function getTypeName(int $nb = 0): string
        {
            return 'HR Lifecycle';
        }

        public static function canView(): bool
        {
            return true;
        }

        public static function canCreate(): bool
        {
            return true;
        }

        public static function getMenuName(): string
        {
            return 'HR Onboarding';
        }

        /**
         * @return array<string, mixed>
         */
        public static function getMenuContent(): array
        {
            $base = '/plugins/onboarding';

            return [
                'title' => self::getMenuName(),
                'page'  => $base . '/front/cases.php',
                'icon'  => 'ti ti-user-check',
                'links' => [
                    'search' => $base . '/front/cases.php',
                    'config' => $base . '/front/config.form.php',
                ],
            ];
        }
    }
}
