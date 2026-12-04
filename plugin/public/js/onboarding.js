/**
 * glpi-onboarding — Strict-CSP Frontend Controller (script-src 'self')
 * Zero inline scripts, zero eval, zero inline event handlers.
 */
'use strict';

(function () {
    function initPortal() {
        const portal = document.querySelector('[data-onboarding-portal="1"]');
        if (!portal) {
            return;
        }

        const typeSelect = document.getElementById('onboarding-filter-type');
        const statusSelect = document.getElementById('onboarding-filter-status');
        const searchInput = document.getElementById('onboarding-filter-search');
        const table = document.getElementById('onboarding-cases-table');

        function applyFilters() {
            if (!table) {
                return;
            }
            const typeVal = typeSelect ? typeSelect.value : '';
            const statusVal = statusSelect ? statusSelect.value : '';
            const searchVal = searchInput ? searchInput.value.trim().toLowerCase() : '';

            const rows = table.querySelectorAll('tbody tr.onboarding-case-row');
            rows.forEach((row) => {
                const rowType = row.getAttribute('data-case-type') || '';
                const rowStatus = row.getAttribute('data-case-status') || '';
                const rowSearch = row.getAttribute('data-case-search') || '';
                const caseId = row.getAttribute('data-case-id') || '';

                const matchType = typeVal === '' || rowType === typeVal;
                const matchStatus = statusVal === '' || rowStatus === statusVal;
                const matchSearch = searchVal === '' || rowSearch.includes(searchVal);

                const visible = matchType && matchStatus && matchSearch;
                row.classList.toggle('d-none', !visible);

                const timelineRow = table.querySelector(`tr.onboarding-timeline-row[data-timeline-for="${CSS.escape(caseId)}"]`);
                if (timelineRow && !visible) {
                    timelineRow.classList.add('d-none');
                }
            });
        }

        if (typeSelect) {
            typeSelect.addEventListener('change', applyFilters);
        }
        if (statusSelect) {
            statusSelect.addEventListener('change', applyFilters);
        }
        if (searchInput) {
            searchInput.addEventListener('input', applyFilters);
        }

        const toggleButtons = portal.querySelectorAll('.onboarding-toggle-timeline');
        toggleButtons.forEach((btn) => {
            btn.addEventListener('click', () => {
                const caseId = btn.getAttribute('data-target-case');
                if (!caseId || !table) {
                    return;
                }
                const timelineRow = table.querySelector(`tr.onboarding-timeline-row[data-timeline-for="${CSS.escape(caseId)}"]`);
                if (!timelineRow) {
                    return;
                }
                const isHidden = timelineRow.classList.toggle('d-none');
                btn.setAttribute('aria-expanded', isHidden ? 'false' : 'true');
            });
        });

        const blueprintSelect = document.getElementById('onboarding-blueprint-select');
        const blueprintHint = document.getElementById('onboarding-blueprint-hint');

        function updateBlueprintHint() {
            if (!blueprintSelect || !blueprintHint) {
                return;
            }
            const opt = blueprintSelect.options[blueprintSelect.selectedIndex];
            if (!opt) {
                return;
            }
            const tasks = opt.getAttribute('data-task-count') || '0';
            const approvals = opt.getAttribute('data-approvals') || '';
            const approvalText = approvals !== ''
                ? `Approval gate: ${approvals}.`
                : 'No pre-provisioning approval gate required.';
            blueprintHint.textContent = `${tasks} milestone tasks. ${approvalText}`;
        }

        if (blueprintSelect) {
            blueprintSelect.addEventListener('change', updateBlueprintHint);
            updateBlueprintHint();
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initPortal);
    } else {
        initPortal();
    }
})();
