<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — HR Arrivals, Departures & Mobility Orchestrator
 * -------------------------------------------------------------------------
 *
 * @copyright Copyright (C) 2026 0xNath
 * @license   GPL-3.0-or-later https://www.gnu.org/licenses/gpl-3.0.html
 * -------------------------------------------------------------------------
 */

declare(strict_types=1);

use Glpi\Plugin\Hooks;
use GlpiPlugin\Onboarding\Config;
use GlpiPlugin\Onboarding\OnboardingMenu;

define('PLUGIN_ONBOARDING_VERSION', '0.2.0');
define('PLUGIN_ONBOARDING_MIN_GLPI', '11.0.0');
define('PLUGIN_ONBOARDING_MAX_GLPI', '12.0.99');

// Fail-open PSR-4 autoloader so the plugin works even without Composer vendor/.
spl_autoload_register(static function (string $class): void {
    $prefix = 'GlpiPlugin\\Onboarding\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $relative = substr($class, strlen($prefix));
    $path = __DIR__ . '/src/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($path)) {
        require_once $path;
    }
});

/**
 * Initialize plugin hooks safely across GLPI 11 and GLPI 12.
 */
function plugin_init_onboarding(): void
{
    global $PLUGIN_HOOKS;

    // Guarded: Hooks::CSRF_COMPLIANT was removed in GLPI 12.
    if (class_exists(Hooks::class) && defined(Hooks::class . '::CSRF_COMPLIANT')) {
        $csrfHook = constant(Hooks::class . '::CSRF_COMPLIANT');
        $PLUGIN_HOOKS[$csrfHook]['onboarding'] = true;
    }

    // Mark webhook secrets as secured config keys so GLPI encrypts them at rest.
    if (class_exists(Hooks::class) && defined(Hooks::class . '::SECURED_CONFIGS')) {
        $securedHook = constant(Hooks::class . '::SECURED_CONFIGS');
        $PLUGIN_HOOKS[$securedHook]['onboarding'] = Config::SECURED_KEYS;
    }

    // Native Tabler CSS and strict-CSP JavaScript assets.
    $cssHook = (class_exists(Hooks::class) && defined(Hooks::class . '::ADD_CSS'))
        ? constant(Hooks::class . '::ADD_CSS')
        : 'add_css';
    $jsHook = (class_exists(Hooks::class) && defined(Hooks::class . '::ADD_JAVASCRIPT'))
        ? constant(Hooks::class . '::ADD_JAVASCRIPT')
        : 'add_javascript';

    $PLUGIN_HOOKS[$cssHook]['onboarding'] = ['css/onboarding.css'];
    $PLUGIN_HOOKS[$jsHook]['onboarding'] = ['js/onboarding.js'];

    // Menu and configuration page registration (fail-open if GLPI session is absent).
    $menuHook = (class_exists(Hooks::class) && defined(Hooks::class . '::MENU_TOADD'))
        ? constant(Hooks::class . '::MENU_TOADD')
        : 'menu_toadd';
    $configHook = (class_exists(Hooks::class) && defined(Hooks::class . '::CONFIG_PAGE'))
        ? constant(Hooks::class . '::CONFIG_PAGE')
        : 'config_page';

    $PLUGIN_HOOKS[$menuHook]['onboarding'] = [
        'tools' => OnboardingMenu::class,
    ];
    $PLUGIN_HOOKS[$configHook]['onboarding'] = 'front/config.form.php';

    // Allow HMAC-signed inbound HRIS webhooks and pre-boarding self-service links on GLPI 11/12 Firewall.
    if (
        class_exists(\Glpi\Http\Firewall::class)
        && method_exists(\Glpi\Http\Firewall::class, 'addPluginStrategyForLegacyScripts')
    ) {
        \Glpi\Http\Firewall::addPluginStrategyForLegacyScripts(
            'onboarding',
            '#^/front/webhook\.php$#',
            \Glpi\Http\Firewall::STRATEGY_NO_CHECK
        );
        \Glpi\Http\Firewall::addPluginStrategyForLegacyScripts(
            'onboarding',
            '#^/front/preboarding\.php$#',
            \Glpi\Http\Firewall::STRATEGY_NO_CHECK
        );
    }
}

/**
 * Plugin metadata and version constraints.
 *
 * @return array<string, mixed>
 */
function plugin_version_onboarding(): array
{
    return [
        'name'         => 'HR Lifecycle Onboarding',
        'version'      => PLUGIN_ONBOARDING_VERSION,
        'author'       => '0xNath',
        'license'      => 'GPL-3.0-or-later',
        'homepage'     => 'https://github.com/0xNath/glpi-onboarding',
        'requirements' => [
            'glpi' => [
                'min' => PLUGIN_ONBOARDING_MIN_GLPI,
                'max' => PLUGIN_ONBOARDING_MAX_GLPI,
            ],
            'php' => [
                'min' => '8.2.0',
            ],
        ],
    ];
}

/**
 * Fail-open prerequisites check.
 */
function plugin_onboarding_check_prerequisites(): bool
{
    if (version_compare(PHP_VERSION, '8.2.0', '<')) {
        return false;
    }

    if (defined('GLPI_VERSION')) {
        $glpiVersion = (string) GLPI_VERSION;
        if (
            version_compare($glpiVersion, PLUGIN_ONBOARDING_MIN_GLPI, '<')
            || version_compare($glpiVersion, PLUGIN_ONBOARDING_MAX_GLPI, '>')
        ) {
            return false;
        }
    }

    return true;
}

/**
 * Fail-open configuration check.
 */
function plugin_onboarding_check_config(bool $verbose = false): bool
{
    return true;
}
