<?php

/**
 * -------------------------------------------------------------------------
 * glpi-onboarding — HR & IT Lifecycle Portal Dashboard (Tabler / Strict CSP)
 * -------------------------------------------------------------------------
 *
 * @copyright Copyright (C) 2026 0xNath
 * @license   GPL-3.0-or-later https://www.gnu.org/licenses/gpl-3.0.html
 * -------------------------------------------------------------------------
 */

declare(strict_types=1);

use GlpiPlugin\Onboarding\Blueprint;
use GlpiPlugin\Onboarding\BlueprintRegistry;
use GlpiPlugin\Onboarding\Config;
use GlpiPlugin\Onboarding\CsvExporter;
use GlpiPlugin\Onboarding\EcosystemBridge;
use GlpiPlugin\Onboarding\LifecycleCase;
use GlpiPlugin\Onboarding\LifecycleEngine;
use GlpiPlugin\Onboarding\OnboardingMenu;

$glpiIncludes = dirname(__DIR__, 3) . '/inc/includes.php';
if (is_file($glpiIncludes)) {
    include $glpiIncludes;
}

if (class_exists(\Session::class) && method_exists(\Session::class, 'checkLoginUser')) {
    \Session::checkLoginUser();
}

if (!OnboardingMenu::canView()) {
    http_response_code(403);
    echo '<div class="alert alert-danger m-3">Access denied.</div>';
    return;
}

$registry = new BlueprintRegistry();
$bridge = new EcosystemBridge();
$engine = new LifecycleEngine($registry, $bridge);

$flashMessage = null;
$flashType = 'success';
$createdCase = null;

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST' && OnboardingMenu::canCreate()) {
    Config::verifyCsrf($_POST);
    try {
        $blueprintId = trim((string) ($_POST['blueprint_id'] ?? ''));
        $blueprint = $registry->get($blueprintId);
        if ($blueprint === null) {
            throw new \InvalidArgumentException('Please select a valid lifecycle blueprint.');
        }

        $effectiveStr = trim((string) ($_POST['effective_date'] ?? ''));
        $effectiveDate = \DateTimeImmutable::createFromFormat('!Y-m-d', $effectiveStr);
        if ($effectiveDate === false) {
            throw new \InvalidArgumentException('Effective date must be formatted as YYYY-MM-DD.');
        }

        $createdCase = $engine->createCase(
            blueprint: $blueprint,
            subject: [
                'employee_id'   => trim((string) ($_POST['employee_id'] ?? '')),
                'full_name'     => trim((string) ($_POST['full_name'] ?? '')),
                'email'         => trim((string) ($_POST['email'] ?? '')),
                'department'    => trim((string) ($_POST['department'] ?? '')),
                'job_role'      => trim((string) ($_POST['job_role'] ?? '')),
                'manager_email' => trim((string) ($_POST['manager_email'] ?? '')),
            ],
            effectiveDate: $effectiveDate,
            options: [
                'emergency' => !empty($_POST['emergency']),
                'actor'     => (string) ($_SESSION['glpiname'] ?? 'hr-portal'),
            ]
        );
        $flashMessage = sprintf('Lifecycle case %s created (%s).', $createdCase->id, $createdCase->status);
    } catch (\Throwable $e) {
        $flashType = 'danger';
        $flashMessage = $e->getMessage();
    }
}

// Assemble preview cases for dashboard display (includes any newly created case in this request).
$today = new \DateTimeImmutable('today');
$cases = [];
if ($createdCase !== null) {
    $cases[] = $createdCase;
}

$sampleArrivalBp = $registry->get('arrival-engineering');
$sampleDepartureBp = $registry->get('departure-standard');
$sampleMobilityBp = $registry->get('mobility-internal');

if ($sampleArrivalBp !== null) {
    $cases[] = $engine->createCase(
        $sampleArrivalBp,
        [
            'employee_id'   => 'EMP-2026-041',
            'full_name'     => 'Camille Laurent',
            'email'         => 'camille.laurent@example.org',
            'department'    => 'Engineering',
            'job_role'      => 'Software Engineer',
            'manager_email' => 'lead.eng@example.org',
        ],
        $today->modify('+10 days'),
        ['case_id' => 'ARR-2026-DEMO01']
    );
}
if ($sampleDepartureBp !== null) {
    $cases[] = $engine->createCase(
        $sampleDepartureBp,
        [
            'employee_id'   => 'EMP-2022-019',
            'full_name'     => 'Marc Lefevre',
            'email'         => 'marc.lefevre@example.org',
            'department'    => 'Operations',
            'job_role'      => 'Site Technician',
            'manager_email' => 'ops.mgr@example.org',
        ],
        $today->modify('-2 days'),
        ['case_id' => 'DEP-2026-DEMO02']
    );
}
if ($sampleMobilityBp !== null) {
    $cases[] = $engine->createCase(
        $sampleMobilityBp,
        [
            'employee_id'   => 'EMP-2024-088',
            'full_name'     => 'Sonia Benali',
            'email'         => 'sonia.benali@example.org',
            'department'    => 'Security',
            'job_role'      => 'SOC Analyst',
            'manager_email' => 'ciso@example.org',
        ],
        $today->modify('+5 days'),
        ['case_id' => 'MOB-2026-DEMO03']
    );
}

$kpiArrivals = 0;
$kpiDepartures = 0;
$kpiPendingApprovals = 0;
$kpiOverdueAssets = 0;

foreach ($cases as $c) {
    if ($c->caseType === Blueprint::TYPE_ARRIVAL && $c->status !== LifecycleCase::STATUS_COMPLETED && $c->status !== LifecycleCase::STATUS_CANCELLED) {
        $kpiArrivals++;
    }
    if ($c->caseType === Blueprint::TYPE_DEPARTURE && $c->status !== LifecycleCase::STATUS_COMPLETED && $c->status !== LifecycleCase::STATUS_CANCELLED) {
        $kpiDepartures++;
    }
    if ($c->status === LifecycleCase::STATUS_AWAITING_APPROVAL) {
        $kpiPendingApprovals++;
    }
    $sla = $engine->computeSlaSummary($c, $today);
    $kpiOverdueAssets += (int) $sla['overdue_asset_returns'];
}

if (($_GET['export'] ?? '') === 'csv') {
    $csv = CsvExporter::exportCases($cases, $engine, $today);
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="onboarding-compliance-' . $today->format('Ymd') . '.csv"');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store');
    echo $csv;
    return;
}

if (class_exists(\Html::class) && method_exists(\Html::class, 'header')) {
    \Html::header('HR Lifecycle Onboarding', $_SERVER['PHP_SELF'] ?? '', 'tools', OnboardingMenu::class);
}

$e = static fn(string $v): string => htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$csrfToken = Config::getCsrfToken();
$blueprints = $registry->list();
?>
<div class="container-xl onboarding-portal py-3" data-onboarding-portal="1">
    <div class="page-header d-print-none mb-3">
        <div class="row align-items-center">
            <div class="col">
                <div class="page-pretitle">GLPI HR &amp; IT Lifecycle Orchestrator</div>
                <h2 class="page-title">
                    <i class="ti ti-user-check me-2" aria-hidden="true"></i>
                    Onboarding, Offboarding &amp; Mobility
                </h2>
            </div>
            <div class="col-auto ms-auto d-flex gap-2">
                <a href="cases.php?export=csv" class="btn btn-outline-primary">
                    <i class="ti ti-file-spreadsheet me-1" aria-hidden="true"></i>
                    Export Compliance CSV
                </a>
                <a href="config.form.php" class="btn btn-outline-secondary">
                    <i class="ti ti-settings me-1" aria-hidden="true"></i>
                    Configuration
                </a>
            </div>
        </div>
    </div>

    <?php if ($flashMessage !== null): ?>
        <div class="alert alert-<?= $e($flashType) ?>" role="alert">
            <?= $e($flashMessage) ?>
        </div>
    <?php endif; ?>

    <!-- KPI Cards -->
    <div class="row row-deck row-cards mb-4">
        <div class="col-sm-6 col-lg-3">
            <div class="card">
                <div class="card-body">
                    <div class="d-flex align-items-center">
                        <div class="subheader">Upcoming Arrivals</div>
                        <span class="ms-auto text-primary"><i class="ti ti-user-plus" aria-hidden="true"></i></span>
                    </div>
                    <div class="h1 mb-0 mt-2"><?= $kpiArrivals ?></div>
                </div>
            </div>
        </div>
        <div class="col-sm-6 col-lg-3">
            <div class="card">
                <div class="card-body">
                    <div class="d-flex align-items-center">
                        <div class="subheader">Active Departures</div>
                        <span class="ms-auto text-warning"><i class="ti ti-user-minus" aria-hidden="true"></i></span>
                    </div>
                    <div class="h1 mb-0 mt-2"><?= $kpiDepartures ?></div>
                </div>
            </div>
        </div>
        <div class="col-sm-6 col-lg-3">
            <div class="card">
                <div class="card-body">
                    <div class="d-flex align-items-center">
                        <div class="subheader">Pending Approvals</div>
                        <span class="ms-auto text-info"><i class="ti ti-shield-check" aria-hidden="true"></i></span>
                    </div>
                    <div class="h1 mb-0 mt-2"><?= $kpiPendingApprovals ?></div>
                </div>
            </div>
        </div>
        <div class="col-sm-6 col-lg-3">
            <div class="card">
                <div class="card-body">
                    <div class="d-flex align-items-center">
                        <div class="subheader">Overdue Asset Returns</div>
                        <span class="ms-auto text-danger"><i class="ti ti-device-laptop-off" aria-hidden="true"></i></span>
                    </div>
                    <div class="h1 mb-0 mt-2"><?= $kpiOverdueAssets ?></div>
                </div>
            </div>
        </div>
    </div>

    <div class="row row-cards">
        <!-- Filterable Cases Table & Milestone Timeline -->
        <div class="col-lg-8">
            <div class="card">
                <div class="card-header">
                    <h3 class="card-title">Lifecycle Cases</h3>
                    <div class="card-actions d-flex gap-2">
                        <select class="form-select form-select-sm" id="onboarding-filter-type" aria-label="Filter by lifecycle type">
                            <option value="">All types</option>
                            <option value="arrival">Arrival</option>
                            <option value="departure">Departure</option>
                            <option value="mobility">Mobility</option>
                        </select>
                        <select class="form-select form-select-sm" id="onboarding-filter-status" aria-label="Filter by status">
                            <option value="">All statuses</option>
                            <option value="draft">Draft</option>
                            <option value="awaiting_approval">Awaiting approval</option>
                            <option value="in_progress">In progress</option>
                            <option value="completed">Completed</option>
                            <option value="cancelled">Cancelled</option>
                        </select>
                        <input type="search" class="form-control form-control-sm" id="onboarding-filter-search" placeholder="Search employee or ref..." aria-label="Search cases">
                    </div>
                </div>
                <div class="table-responsive">
                    <table class="table table-vcenter card-table onboarding-cases-table" id="onboarding-cases-table">
                        <thead>
                            <tr>
                                <th>Case</th>
                                <th>Employee</th>
                                <th>Type</th>
                                <th>Effective Date</th>
                                <th>Status</th>
                                <th class="w-1">Timeline</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($cases as $c): ?>
                                <?php
                                $sla = $engine->computeSlaSummary($c, $today);
                                $statusClass = match ($c->status) {
                                    LifecycleCase::STATUS_AWAITING_APPROVAL => 'bg-yellow-lt',
                                    LifecycleCase::STATUS_IN_PROGRESS       => 'bg-blue-lt',
                                    LifecycleCase::STATUS_COMPLETED         => 'bg-green-lt',
                                    LifecycleCase::STATUS_CANCELLED         => 'bg-secondary-lt',
                                    default                                 => 'bg-muted-lt',
                                };
                                $typeClass = match ($c->caseType) {
                                    Blueprint::TYPE_ARRIVAL   => 'bg-primary-lt',
                                    Blueprint::TYPE_DEPARTURE => 'bg-red-lt',
                                    Blueprint::TYPE_MOBILITY  => 'bg-purple-lt',
                                    default                   => 'bg-secondary-lt',
                                };
                                $searchHaystack = strtolower($c->id . ' ' . ($c->subject['full_name'] ?? '') . ' ' . ($c->subject['email'] ?? '') . ' ' . ($c->subject['department'] ?? ''));
                                ?>
                                <tr class="onboarding-case-row"
                                    data-case-id="<?= $e($c->id) ?>"
                                    data-case-type="<?= $e($c->caseType) ?>"
                                    data-case-status="<?= $e($c->status) ?>"
                                    data-case-search="<?= $e($searchHaystack) ?>">
                                    <td class="fw-bold"><?= $e($c->id) ?></td>
                                    <td>
                                        <div><?= $e((string) ($c->subject['full_name'] ?? '')) ?></div>
                                        <div class="text-secondary small"><?= $e((string) ($c->subject['email'] ?? '')) ?></div>
                                    </td>
                                    <td><span class="badge <?= $typeClass ?>"><?= $e($c->caseType) ?></span></td>
                                    <td>
                                        <div><?= $e($c->effectiveDate->format('Y-m-d')) ?></div>
                                        <div class="text-secondary small">
                                            <?= $sla['days_until_effective'] >= 0
                                                ? 'D-' . $sla['days_until_effective']
                                                : 'D+' . abs((int) $sla['days_until_effective']) ?>
                                        </div>
                                    </td>
                                    <td><span class="badge <?= $statusClass ?>"><?= $e($c->status) ?></span></td>
                                    <td>
                                        <button type="button"
                                                class="btn btn-sm btn-outline-primary onboarding-toggle-timeline"
                                                data-target-case="<?= $e($c->id) ?>"
                                                aria-expanded="false">
                                            <i class="ti ti-timeline me-1" aria-hidden="true"></i>
                                            Steps (<?= count($c->tasks) ?>)
                                        </button>
                                    </td>
                                </tr>
                                <tr class="onboarding-timeline-row d-none" data-timeline-for="<?= $e($c->id) ?>">
                                    <td colspan="6" class="bg-surface-secondary">
                                        <div class="onboarding-timeline p-2">
                                            <?php foreach ($c->tasks as $t): ?>
                                                <div class="onboarding-milestone" data-task-status="<?= $e((string) $t['status']) ?>">
                                                    <span class="badge bg-azure-lt onboarding-offset-badge"><?= $e((string) $t['offset_label']) ?></span>
                                                    <span class="onboarding-milestone-title"><?= $e((string) $t['title']) ?></span>
                                                    <span class="text-secondary small ms-auto"><?= $e((string) $t['due_date']) ?></span>
                                                    <span class="badge bg-secondary-lt ms-2"><?= $e((string) $t['status']) ?></span>
                                                </div>
                                            <?php endforeach; ?>
                                        </div>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- Blueprint Selector & New Case Form -->
        <div class="col-lg-4">
            <div class="card">
                <div class="card-header">
                    <h3 class="card-title">
                        <i class="ti ti-template me-1" aria-hidden="true"></i>
                        New Lifecycle Case
                    </h3>
                </div>
                <div class="card-body">
                    <form method="post" action="" id="onboarding-create-form">
                        <?php if ($csrfToken !== ''): ?>
                            <input type="hidden" name="_glpi_csrf_token" value="<?= $e($csrfToken) ?>">
                        <?php endif; ?>

                        <div class="mb-3">
                            <label class="form-label required" for="onboarding-blueprint-select">Blueprint</label>
                            <select class="form-select" id="onboarding-blueprint-select" name="blueprint_id" required>
                                <?php foreach ($blueprints as $bp): ?>
                                    <option value="<?= $e($bp->id) ?>"
                                            data-case-type="<?= $e($bp->caseType) ?>"
                                            data-approvals="<?= $e(implode(', ', $bp->effectiveApprovalRoles())) ?>"
                                            data-task-count="<?= count($bp->tasks) ?>">
                                        <?= $e($bp->name) ?> (<?= $e($bp->caseType) ?>)
                                    </option>
                                <?php endforeach; ?>
                            </select>
                            <div class="form-hint" id="onboarding-blueprint-hint">
                                Select a blueprint to expand its milestone tasks and approval gates.
                            </div>
                        </div>

                        <div class="mb-3">
                            <label class="form-label required" for="onboarding-full-name">Employee Full Name</label>
                            <input type="text" class="form-control" id="onboarding-full-name" name="full_name" required>
                        </div>

                        <div class="mb-3">
                            <label class="form-label required" for="onboarding-email">Corporate Email</label>
                            <input type="email" class="form-control" id="onboarding-email" name="email" required>
                        </div>

                        <div class="row g-2 mb-3">
                            <div class="col-6">
                                <label class="form-label" for="onboarding-department">Department</label>
                                <input type="text" class="form-control" id="onboarding-department" name="department" placeholder="Engineering">
                            </div>
                            <div class="col-6">
                                <label class="form-label" for="onboarding-job-role">Job Role</label>
                                <input type="text" class="form-control" id="onboarding-job-role" name="job_role" placeholder="Software Engineer">
                            </div>
                        </div>

                        <div class="mb-3">
                            <label class="form-label required" for="onboarding-effective-date">Effective Date</label>
                            <input type="date" class="form-control" id="onboarding-effective-date" name="effective_date" value="<?= $e($today->modify('+14 days')->format('Y-m-d')) ?>" required>
                        </div>

                        <div class="mb-3">
                            <label class="form-check">
                                <input type="checkbox" class="form-check-input" name="emergency" value="1">
                                <span class="form-check-label">Emergency offboarding (immediate HR + IT Security approval gate)</span>
                            </label>
                        </div>

                        <div class="alert alert-info py-2 small" role="note">
                            <i class="ti ti-lock me-1" aria-hidden="true"></i>
                            Zero-plaintext policy: initial credentials are handed off exclusively via <strong>glpi-vault</strong>.
                        </div>

                        <button type="submit" class="btn btn-primary w-100">
                            <i class="ti ti-plus me-1" aria-hidden="true"></i>
                            Create Lifecycle Case
                        </button>
                    </form>
                </div>
            </div>
        </div>
    </div>
</div>
<?php
if (class_exists(\Html::class) && method_exists(\Html::class, 'footer')) {
    \Html::footer();
}
