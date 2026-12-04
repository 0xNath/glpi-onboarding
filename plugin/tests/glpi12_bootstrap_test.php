<?php

declare(strict_types=1);

/**
 * GLPI 12 Bootstrap Regression Test
 *
 * Verifies:
 * 1. plugin_init_onboarding() succeeds when Glpi\Plugin\Hooks::CSRF_COMPLIANT is NOT defined (GLPI 12).
 * 2. Hooks::SECURED_CONFIGS registers webhook secrets ('n8n_hmac_secret', 'hr_webhook_secret').
 * 3. No CommonDBTM/CommonGLPI subclass redeclares `$rightname`.
 * 4. Config::verifyCsrf() and Config::getCsrfToken() guard GLPI 12 deprecations cleanly.
 * 5. Strict CSP invariant: front/*.php contain zero inline <script> or <style> tags.
 */

namespace Glpi\Plugin {
    // Simulate GLPI 12.0.2 Hooks class: CSRF_COMPLIANT is intentionally NOT defined.
    final class Hooks
    {
        public const SECURED_CONFIGS = 'secured_configs';
        public const ADD_CSS         = 'add_css';
        public const ADD_JAVASCRIPT  = 'add_javascript';
        public const MENU_TOADD      = 'menu_toadd';
        public const CONFIG_PAGE     = 'config_page';
    }
}

namespace Glpi\Http {
    // Simulate GLPI 12 Firewall registration API.
    final class Firewall
    {
        public const STRATEGY_NO_CHECK = 'no_check';

        /** @var list<array{plugin: string, pattern: string, strategy: string}> */
        public static array $registered = [];

        public static function addPluginStrategyForLegacyScripts(string $plugin, string $pattern, string $strategy): void
        {
            self::$registered[] = [
                'plugin'   => $plugin,
                'pattern'  => $pattern,
                'strategy' => $strategy,
            ];
        }
    }
}

namespace {
    define('GLPI_VERSION', '12.0.2');

    require_once __DIR__ . '/bootstrap.php';

    use Glpi\Plugin\Hooks;
    use GlpiPlugin\Onboarding\Config;
    use GlpiPlugin\Onboarding\OnboardingMenu;

    $t = new TestRunner();

    $t->assertTrue(!defined(Hooks::class . '::CSRF_COMPLIANT'), 'Simulated GLPI 12 Hooks::CSRF_COMPLIANT must be undefined');

    $PLUGIN_HOOKS = [];
    plugin_init_onboarding();

    $t->assertTrue(
        isset($PLUGIN_HOOKS[Hooks::SECURED_CONFIGS]['onboarding']),
        'Hooks::SECURED_CONFIGS must be registered for onboarding'
    );
    $t->assertSame(
        ['n8n_hmac_secret', 'hr_webhook_secret', 'preboarding_hmac_secret'],
        $PLUGIN_HOOKS[Hooks::SECURED_CONFIGS]['onboarding'],
        'Webhook and pre-boarding HMAC secrets must be registered in SECURED_CONFIGS'
    );
    $t->assertSame(2, count(\Glpi\Http\Firewall::$registered), 'Firewall registers both webhook.php and preboarding.php');
    $t->assertSame('#^/front/webhook\.php$#', \Glpi\Http\Firewall::$registered[0]['pattern'], 'Firewall allows webhook.php');
    $t->assertSame('#^/front/preboarding\.php$#', \Glpi\Http\Firewall::$registered[1]['pattern'], 'Firewall allows preboarding.php');
    $t->assertSame(\Glpi\Http\Firewall::STRATEGY_NO_CHECK, \Glpi\Http\Firewall::$registered[1]['strategy'], 'preboarding.php uses STRATEGY_NO_CHECK');
    $t->assertSame(['css/onboarding.css'], $PLUGIN_HOOKS[Hooks::ADD_CSS]['onboarding'], 'CSS asset registered');
    $t->assertSame(['js/onboarding.js'], $PLUGIN_HOOKS[Hooks::ADD_JAVASCRIPT]['onboarding'], 'JS asset registered');
    $t->assertSame('front/config.form.php', $PLUGIN_HOOKS[Hooks::CONFIG_PAGE]['onboarding'], 'Config page registered');
    $t->assertTrue(plugin_onboarding_check_prerequisites(), 'Prerequisites pass on PHP >= 8.2 and GLPI 12.0.2');
    $t->assertTrue(plugin_onboarding_check_config(), 'Config check is fail-open');

    $version = plugin_version_onboarding();
    $t->assertSame('0.2.0', $version['version'], 'Plugin version is 0.2.0');
    $t->assertSame('11.0.0', $version['requirements']['glpi']['min'], 'GLPI min version is 11.0.0');
    $t->assertSame('12.0.99', $version['requirements']['glpi']['max'], 'GLPI max version is 12.0.99');
    $t->assertSame('8.2.0', $version['requirements']['php']['min'], 'PHP min version is 8.2.0');
    $t->assertSame('GPL-3.0-or-later', $version['license'], 'License is GPL-3.0-or-later');

    // Ensure OnboardingMenu does not redeclare $rightname.
    $ref = new ReflectionClass(OnboardingMenu::class);
    $t->assertTrue(!$ref->hasProperty('rightname'), 'OnboardingMenu must NOT declare $rightname');
    $t->assertTrue($ref->hasMethod('canView') && $ref->hasMethod('canCreate'), 'OnboardingMenu overrides canView/canCreate');

    // Guarded CSRF helpers on GLPI 12.
    $t->assertTrue(Config::verifyCsrf([]), 'Config::verifyCsrf succeeds cleanly on GLPI 12');
    $t->assertSame('', Config::getCsrfToken(), 'Config::getCsrfToken fails open without Session');

    // Static CSP check on all front/*.php files.
    foreach (glob(dirname(__DIR__) . '/front/*.php') ?: [] as $frontFile) {
        $src = (string) file_get_contents($frontFile);
        $t->assertTrue(
            !preg_match('/<script\b/i', $src),
            basename($frontFile) . ' must not contain inline <script> tags'
        );
        $t->assertTrue(
            !preg_match('/<style\b/i', $src),
            basename($frontFile) . ' must not contain inline <style> tags'
        );
        $t->assertTrue(
            !preg_match('/\bon(click|change|input|submit|load)\s*=/i', $src),
            basename($frontFile) . ' must not contain inline event handlers'
        );
    }

    $t->finish('glpi12_bootstrap_test');
}
