<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — Install and uninstall hooks
 * -------------------------------------------------------------------------
 *
 * @copyright Copyright (C) 2026 0xNath
 * @license   GPL-3.0-or-later https://www.gnu.org/licenses/gpl-3.0.html
 * -------------------------------------------------------------------------
 */

declare(strict_types=1);

use GlpiPlugin\Onboarding\Config;

/**
 * Install plugin tables and default configuration.
 */
function plugin_onboarding_install(): bool
{
    global $DB;

    if (class_exists('Config')) {
        \Config::setConfigurationValues(Config::CONTEXT, Config::defaults());
    }

    if (!isset($DB) || !is_object($DB)) {
        return true;
    }

    $charset = method_exists('DBConnection', 'getDefaultCharset')
        ? \DBConnection::getDefaultCharset()
        : 'utf8mb4';
    $collation = method_exists('DBConnection', 'getDefaultCollation')
        ? \DBConnection::getDefaultCollation()
        : 'utf8mb4_unicode_ci';

    $tables = [
        'glpi_plugin_onboarding_blueprints' => "
            CREATE TABLE IF NOT EXISTS `glpi_plugin_onboarding_blueprints` (
                `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
                `slug` VARCHAR(128) NOT NULL,
                `name` VARCHAR(255) NOT NULL,
                `case_type` VARCHAR(32) NOT NULL,
                `job_role` VARCHAR(128) NOT NULL DEFAULT '*',
                `department` VARCHAR(128) NOT NULL DEFAULT '*',
                `contract_type` VARCHAR(64) NOT NULL DEFAULT 'permanent',
                `entities_id` INT UNSIGNED NOT NULL DEFAULT 0,
                `definition_json` LONGTEXT NOT NULL,
                `is_active` TINYINT(1) NOT NULL DEFAULT 1,
                `date_creation` TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
                `date_mod` TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                PRIMARY KEY (`id`),
                UNIQUE KEY `uniq_slug` (`slug`),
                KEY `idx_case_type` (`case_type`)
            ) ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation}
        ",
        'glpi_plugin_onboarding_cases' => "
            CREATE TABLE IF NOT EXISTS `glpi_plugin_onboarding_cases` (
                `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
                `case_ref` VARCHAR(64) NOT NULL,
                `case_type` VARCHAR(32) NOT NULL,
                `blueprint_slug` VARCHAR(128) NOT NULL,
                `status` VARCHAR(32) NOT NULL DEFAULT 'draft',
                `employee_id` VARCHAR(128) NOT NULL,
                `employee_name` VARCHAR(255) NOT NULL,
                `employee_email` VARCHAR(255) NOT NULL,
                `department` VARCHAR(128) NOT NULL DEFAULT '',
                `job_role` VARCHAR(128) NOT NULL DEFAULT '',
                `manager_email` VARCHAR(255) NOT NULL DEFAULT '',
                `effective_date` DATE NOT NULL,
                `is_emergency` TINYINT(1) NOT NULL DEFAULT 0,
                `approval_mode` VARCHAR(32) NOT NULL DEFAULT 'none',
                `approval_ref` VARCHAR(128) NULL DEFAULT NULL,
                `runbook_ref` VARCHAR(128) NULL DEFAULT NULL,
                `entities_id` INT UNSIGNED NOT NULL DEFAULT 0,
                `date_creation` TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
                `date_mod` TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                PRIMARY KEY (`id`),
                UNIQUE KEY `uniq_case_ref` (`case_ref`),
                KEY `idx_status` (`status`),
                KEY `idx_effective_date` (`effective_date`)
            ) ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation}
        ",
        'glpi_plugin_onboarding_tasks' => "
            CREATE TABLE IF NOT EXISTS `glpi_plugin_onboarding_tasks` (
                `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
                `case_ref` VARCHAR(64) NOT NULL,
                `step_id` VARCHAR(64) NOT NULL,
                `title` VARCHAR(255) NOT NULL,
                `category` VARCHAR(64) NOT NULL,
                `offset_days` INT NOT NULL DEFAULT 0,
                `due_date` DATE NOT NULL,
                `status` VARCHAR(32) NOT NULL DEFAULT 'pending',
                `n8n_action` VARCHAR(64) NULL DEFAULT NULL,
                `requires_approval` TINYINT(1) NOT NULL DEFAULT 0,
                `requires_vault` TINYINT(1) NOT NULL DEFAULT 0,
                `vault_ref` VARCHAR(128) NULL DEFAULT NULL,
                `glpi_itemtype` VARCHAR(64) NOT NULL DEFAULT 'Ticket',
                `glpi_items_id` INT UNSIGNED NULL DEFAULT NULL,
                `idempotency_key` VARCHAR(128) NOT NULL,
                `date_mod` TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                PRIMARY KEY (`id`),
                UNIQUE KEY `uniq_idempotency` (`idempotency_key`),
                KEY `idx_case_ref` (`case_ref`),
                KEY `idx_status` (`status`)
            ) ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation}
        ",
        'glpi_plugin_onboarding_audit' => "
            CREATE TABLE IF NOT EXISTS `glpi_plugin_onboarding_audit` (
                `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
                `event_type` VARCHAR(128) NOT NULL,
                `case_ref` VARCHAR(64) NOT NULL,
                `actor` VARCHAR(255) NOT NULL,
                `severity` VARCHAR(32) NOT NULL DEFAULT 'info',
                `payload_json` LONGTEXT NOT NULL,
                `date_creation` TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (`id`),
                KEY `idx_case_ref` (`case_ref`),
                KEY `idx_event_type` (`event_type`)
            ) ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation}
        ",
    ];

    foreach ($tables as $name => $sql) {
        if (method_exists($DB, 'tableExists') && $DB->tableExists($name)) {
            continue;
        }
        if (method_exists($DB, 'doQuery')) {
            $DB->doQuery($sql);
        }
    }

    return true;
}

/**
 * Uninstall plugin tables and configuration.
 */
function plugin_onboarding_uninstall(): bool
{
    global $DB;

    if (class_exists('Config')) {
        \Config::deleteConfigurationValues(Config::CONTEXT, array_keys(Config::defaults()));
    }

    if (isset($DB) && is_object($DB) && method_exists($DB, 'doQuery')) {
        foreach ([
            'glpi_plugin_onboarding_audit',
            'glpi_plugin_onboarding_tasks',
            'glpi_plugin_onboarding_cases',
            'glpi_plugin_onboarding_blueprints',
        ] as $table) {
            $DB->doQuery("DROP TABLE IF EXISTS `{$table}`");
        }
    }

    return true;
}
