/**
 * SBOM Generator & Analyzer - Main Application Controller
 * Handles UI interactions, state management, navigation, and chart rendering
 */

const SBOMApp = (() => {
    'use strict';

    // --- Application State ---
    const state = {
        files: [],        // { name, content, size, type }
        components: [],   // parsed components
        vulnerabilities: [],
        vulnSummary: null,
        componentVulnMap: new Map(),
        projectName: 'unnamed-project',
        projectVersion: '0.0.0',
        scanTimestamp: null,
        currentView: 'upload',
        charts: {},
        riskScore: 0,

        // Table state
        sortColumn: 'name',
        sortDirection: 'asc',
        currentPage: 1,
        pageSize: 25,
        searchQuery: '',
        ecosystemFilter: '',
        scopeFilter: '',
        severityFilter: '',
        vulnSearchQuery: '',
    };

    // --- Initialization ---
    function init() {
        setupNavigation();
        setupUpload();
        setupTheme();
        setupMobileMenu();
        setupSearch();
        setupTableSort();
    }

    // --- Navigation ---
    function setupNavigation() {
        document.querySelectorAll('.nav-item').forEach(item => {
            item.addEventListener('click', (e) => {
                e.preventDefault();
                const view = item.dataset.view;
                if (view) navigateTo(view);
            });
        });
    }

    function navigateTo(viewName) {
        state.currentView = viewName;

        // Update nav
        document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
        const activeNav = document.querySelector(`[data-view="${viewName}"]`);
        if (activeNav) activeNav.classList.add('active');

        // Update views
        document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
        const activeView = document.getElementById(`view-${viewName}`);
        if (activeView) activeView.classList.add('active');

        // Close mobile menu
        document.getElementById('sidebar').classList.remove('open');

        // Refresh view content
        if (viewName === 'dashboard') renderDashboard();
        if (viewName === 'components') renderComponentsTable();
        if (viewName === 'vulnerabilities') renderVulnerabilities();
        if (viewName === 'export') showExportView();
    }

    // --- Theme ---
    function setupTheme() {
        const saved = localStorage.getItem('sbom-theme');
        if (saved) document.documentElement.setAttribute('data-theme', saved);

        document.getElementById('themeToggle').addEventListener('click', () => {
            const current = document.documentElement.getAttribute('data-theme');
            const next = current === 'dark' ? 'light' : 'dark';
            document.documentElement.setAttribute('data-theme', next);
            localStorage.setItem('sbom-theme', next);
            // Re-render charts with new theme colors
            if (state.components.length > 0) renderCharts();
        });
    }

    // --- Mobile Menu ---
    function setupMobileMenu() {
        document.getElementById('menuToggle').addEventListener('click', () => {
            document.getElementById('sidebar').classList.toggle('open');
        });

        // Close on overlay click
        document.addEventListener('click', (e) => {
            const sidebar = document.getElementById('sidebar');
            const toggle = document.getElementById('menuToggle');
            if (sidebar.classList.contains('open') && !sidebar.contains(e.target) && !toggle.contains(e.target)) {
                sidebar.classList.remove('open');
            }
        });
    }

    // --- File Upload ---
    function setupUpload() {
        const zone = document.getElementById('uploadZone');
        const input = document.getElementById('fileInput');

        zone.addEventListener('click', () => input.click());

        zone.addEventListener('dragover', (e) => {
            e.preventDefault();
            zone.classList.add('dragover');
        });

        zone.addEventListener('dragleave', () => {
            zone.classList.remove('dragover');
        });

        zone.addEventListener('drop', (e) => {
            e.preventDefault();
            zone.classList.remove('dragover');
            handleFiles(e.dataTransfer.files);
        });

        input.addEventListener('change', (e) => {
            handleFiles(e.target.files);
            input.value = '';
        });

        document.getElementById('clearFiles').addEventListener('click', clearFiles);
        document.getElementById('scanBtn').addEventListener('click', startScan);
    }

    function handleFiles(fileList) {
        for (const file of fileList) {
            // Check if file type is supported
            const type = Parsers.detectFileType(file.name);
            if (!type) {
                showToast(`Unsupported file: ${file.name}`, 'warning');
                continue;
            }

            // Check for duplicates
            if (state.files.some(f => f.name === file.name)) {
                showToast(`File already added: ${file.name}`, 'warning');
                continue;
            }

            const reader = new FileReader();
            reader.onload = (e) => {
                state.files.push({
                    name: file.name,
                    content: e.target.result,
                    size: file.size,
                    type,
                    ecosystem: Parsers.getEcosystem(file.name),
                });
                renderFileQueue();
            };
            reader.readAsText(file);
        }
    }

    function renderFileQueue() {
        const queue = document.getElementById('fileQueue');
        const list = document.getElementById('fileList');

        if (state.files.length === 0) {
            queue.style.display = 'none';
            return;
        }

        queue.style.display = 'block';
        list.innerHTML = state.files.map((f, i) => `
            <div class="file-item">
                <div class="file-item-icon">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
                </div>
                <div class="file-item-info">
                    <div class="file-item-name">${escapeHtml(f.name)}</div>
                    <div class="file-item-meta">${f.ecosystem} &middot; ${formatBytes(f.size)}</div>
                </div>
                <button class="file-item-remove" onclick="SBOMApp.removeFile(${i})" title="Remove file">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
                </button>
            </div>
        `).join('');
    }

    function removeFile(index) {
        state.files.splice(index, 1);
        renderFileQueue();
    }

    function clearFiles() {
        state.files = [];
        renderFileQueue();
    }

    // --- Scanning ---
    async function startScan() {
        if (state.files.length === 0) {
            showToast('Please upload at least one dependency file', 'warning');
            return;
        }

        const scanBtn = document.getElementById('scanBtn');
        const progressEl = document.getElementById('scanProgress');
        const progressBar = document.getElementById('progressBar');
        const progressPercent = document.getElementById('progressPercent');
        const progressStatus = document.getElementById('progressStatus');
        const progressDetails = document.getElementById('progressDetails');

        scanBtn.disabled = true;
        progressEl.style.display = 'block';

        try {
            // Step 1: Parse files (20%)
            updateProgress(5, 'Parsing dependency files...');
            state.components = [];

            for (const file of state.files) {
                try {
                    updateProgress(null, `Parsing ${file.name}...`);
                    const result = Parsers.parse(file.name, file.content);
                    state.components.push(...result.components);

                    if (result.projectName && result.projectName !== 'unknown') {
                        state.projectName = result.projectName;
                    }
                    if (result.projectVersion !== '0.0.0') {
                        state.projectVersion = result.projectVersion;
                    }
                } catch (err) {
                    showToast(`Error parsing ${file.name}: ${err.message}`, 'error');
                    console.error(`Parse error for ${file.name}:`, err);
                }
            }

            // Deduplicate
            state.components = Parsers.deduplicateComponents(state.components);
            updateProgress(20, `Found ${state.components.length} unique components`);

            if (state.components.length === 0) {
                showToast('No components found in uploaded files', 'warning');
                progressEl.style.display = 'none';
                scanBtn.disabled = false;
                return;
            }

            // Step 2: Scan vulnerabilities (20% - 95%)
            // Phase 1 (20-50%): batch discover vuln IDs per component
            // Phase 2 (50-90%): fetch full details for each unique vuln
            updateProgress(25, 'Discovering known vulnerabilities...');
            progressDetails.textContent = `Querying OSV database for ${state.components.length} components...`;

            const scanResults = await VulnScanner.batchScan(state.components, (done, total) => {
                const pct = 20 + Math.round((done / total) * 70);
                const phase = done <= 50 ? 'Discovering vulnerabilities' : 'Fetching vulnerability details';
                updateProgress(pct, `${phase}...`);
            });

            // Step 3: Process results
            updateProgress(92, 'Processing vulnerability data...');
            const processed = VulnScanner.processResults(state.components, scanResults);
            state.vulnerabilities = processed.vulnerabilities;
            state.vulnSummary = processed.summary;
            state.componentVulnMap = processed.componentVulnMap;
            state.riskScore = VulnScanner.calculateRiskScore(processed.summary, state.components.length);

            // Step 4: Generate SBOM (95% - 100%)
            updateProgress(95, 'Generating SBOM documents...');
            state.scanTimestamp = new Date().toISOString();

            updateProgress(100, 'Scan complete!');

            // Update badges
            updateBadges();

            // Show success
            const vulnText = state.vulnSummary.total > 0
                ? `Found ${state.vulnSummary.total} vulnerabilities (${state.vulnSummary.critical} critical, ${state.vulnSummary.high} high)`
                : 'No known vulnerabilities found';
            showToast(`Scan complete! ${state.components.length} components analyzed. ${vulnText}`, 'success');

            // Navigate to dashboard
            setTimeout(() => {
                progressEl.style.display = 'none';
                navigateTo('dashboard');
            }, 1000);

        } catch (err) {
            showToast(`Scan failed: ${err.message}`, 'error');
            console.error('Scan error:', err);
            progressEl.style.display = 'none';
        }

        scanBtn.disabled = false;

        function updateProgress(percent, statusText) {
            if (percent !== null) {
                progressBar.style.width = percent + '%';
                progressPercent.textContent = percent + '%';
            }
            if (statusText) {
                progressStatus.textContent = statusText;
            }
        }
    }

    function updateBadges() {
        const compBadge = document.getElementById('compBadge');
        const vulnBadge = document.getElementById('vulnBadge');
        const dashBadge = document.getElementById('dashBadge');

        if (state.components.length > 0) {
            compBadge.style.display = 'inline';
            compBadge.textContent = state.components.length;
            dashBadge.style.display = 'inline';
            dashBadge.textContent = state.components.length;
        }

        if (state.vulnSummary && state.vulnSummary.total > 0) {
            vulnBadge.style.display = 'inline';
            vulnBadge.textContent = state.vulnSummary.total;
        }
    }

    // --- Dashboard ---
    function renderDashboard() {
        if (state.components.length === 0) {
            document.getElementById('dashboardEmpty').style.display = 'flex';
            document.getElementById('statsGrid').style.display = 'none';
            document.getElementById('downloadBar').style.display = 'none';
            document.getElementById('chartsGrid').style.display = 'none';
            document.getElementById('riskCard').style.display = 'none';
            document.getElementById('topVulnsCard').style.display = 'none';
            return;
        }

        document.getElementById('dashboardEmpty').style.display = 'none';
        document.getElementById('statsGrid').style.display = 'grid';
        document.getElementById('downloadBar').style.display = 'flex';
        document.getElementById('chartsGrid').style.display = 'grid';
        document.getElementById('riskCard').style.display = 'block';

        // Stats
        document.getElementById('statComponents').textContent = state.components.length;
        document.getElementById('statVulnerabilities').textContent = state.vulnSummary.total;
        document.getElementById('statCritical').textContent = `${state.vulnSummary.critical} / ${state.vulnSummary.high}`;

        // Count clean components
        let affectedCount = 0;
        for (const comp of state.components) {
            const key = `${comp.ecosystem}:${comp.name}@${comp.version}`;
            const vulns = state.componentVulnMap.get(key) || [];
            if (vulns.length > 0) affectedCount++;
        }
        document.getElementById('statClean').textContent = state.components.length - affectedCount;

        // Timestamp
        if (state.scanTimestamp) {
            document.getElementById('scanTimestamp').textContent = `Last scan: ${new Date(state.scanTimestamp).toLocaleString()}`;
        }

        // Risk score
        const riskLevel = VulnScanner.getRiskLevel(state.riskScore);
        const riskScoreEl = document.getElementById('riskScore');
        riskScoreEl.textContent = state.riskScore;
        riskScoreEl.className = 'risk-score ' + riskLevel.class;
        document.getElementById('riskLabel').textContent = riskLevel.label;

        // Risk breakdown
        document.getElementById('riskBreakdown').innerHTML = `
            <div class="risk-item risk-item--critical">
                <span class="risk-item-count">${state.vulnSummary.critical}</span>
                <span class="risk-item-label">Critical</span>
            </div>
            <div class="risk-item risk-item--high">
                <span class="risk-item-count">${state.vulnSummary.high}</span>
                <span class="risk-item-label">High</span>
            </div>
            <div class="risk-item risk-item--medium">
                <span class="risk-item-count">${state.vulnSummary.medium}</span>
                <span class="risk-item-label">Medium</span>
            </div>
            <div class="risk-item risk-item--low">
                <span class="risk-item-count">${state.vulnSummary.low}</span>
                <span class="risk-item-label">Low</span>
            </div>
        `;

        // Top vulnerabilities
        if (state.vulnerabilities.length > 0) {
            document.getElementById('topVulnsCard').style.display = 'block';
            const topVulns = state.vulnerabilities.slice(0, 8);
            document.getElementById('topVulnsList').innerHTML = topVulns.map(v => `
                <div class="top-vuln-item" onclick="SBOMApp.showVulnDetail('${v.id}')">
                    <span class="severity-badge severity-badge--${v.severity}">${v.severity}</span>
                    <div class="top-vuln-info">
                        <div class="top-vuln-id">${escapeHtml(v.id)} ${v.cves.length > 0 ? `<span style="color:var(--text-tertiary);font-weight:400;font-size:0.85rem">(${v.cves[0]})</span>` : ''}</div>
                        <div class="top-vuln-pkg">${escapeHtml(v.affectedComponent)} @ ${escapeHtml(v.affectedVersion)}</div>
                    </div>
                    <div class="top-vuln-summary">${escapeHtml(v.summary.substring(0, 80))}</div>
                </div>
            `).join('');
        } else {
            document.getElementById('topVulnsCard').style.display = 'none';
        }

        // Charts
        renderCharts();
    }

    function renderCharts() {
        const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
        const textColor = isDark ? '#8b949e' : '#5f6368';
        const gridColor = isDark ? '#30363d' : '#e1e5eb';

        // Destroy existing charts
        if (state.charts.severity) state.charts.severity.destroy();
        if (state.charts.ecosystem) state.charts.ecosystem.destroy();

        // Severity Chart (Doughnut)
        const sevCtx = document.getElementById('severityChart');
        if (sevCtx && state.vulnSummary) {
            state.charts.severity = new Chart(sevCtx, {
                type: 'doughnut',
                data: {
                    labels: ['Critical', 'High', 'Medium', 'Low'],
                    datasets: [{
                        data: [
                            state.vulnSummary.critical,
                            state.vulnSummary.high,
                            state.vulnSummary.medium,
                            state.vulnSummary.low,
                        ],
                        backgroundColor: ['#d50000', '#ff6d00', '#f9a825', '#2e7d32'],
                        borderWidth: 0,
                        hoverOffset: 8,
                    }],
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    cutout: '65%',
                    plugins: {
                        legend: {
                            position: 'bottom',
                            labels: {
                                color: textColor,
                                padding: 16,
                                usePointStyle: true,
                                pointStyleWidth: 10,
                                font: { size: 12, family: 'Inter' },
                            },
                        },
                    },
                },
            });
        }

        // Ecosystem Chart (Bar)
        const ecoCtx = document.getElementById('ecosystemChart');
        if (ecoCtx) {
            const ecosystemCounts = {};
            state.components.forEach(c => {
                ecosystemCounts[c.ecosystem] = (ecosystemCounts[c.ecosystem] || 0) + 1;
            });

            const ecoColors = {
                'npm': '#cb3837',
                'PyPI': '#3776ab',
                'Go': '#00add8',
                'Maven': '#c71a36',
                'crates.io': '#dea584',
                'RubyGems': '#cc342d',
                'Packagist': '#777bb4',
                'NuGet': '#004880',
                'Pub': '#00bfa5',
            };

            const labels = Object.keys(ecosystemCounts);
            const data = Object.values(ecosystemCounts);
            const colors = labels.map(l => ecoColors[l] || '#1a73e8');

            state.charts.ecosystem = new Chart(ecoCtx, {
                type: 'bar',
                data: {
                    labels,
                    datasets: [{
                        data,
                        backgroundColor: colors.map(c => c + '33'),
                        borderColor: colors,
                        borderWidth: 2,
                        borderRadius: 6,
                        barPercentage: 0.7,
                    }],
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { display: false },
                    },
                    scales: {
                        x: {
                            grid: { display: false },
                            ticks: { color: textColor, font: { size: 12, family: 'Inter' } },
                        },
                        y: {
                            beginAtZero: true,
                            grid: { color: gridColor },
                            ticks: {
                                color: textColor,
                                stepSize: 1,
                                font: { size: 12, family: 'Inter' },
                            },
                        },
                    },
                },
            });
        }
    }

    // --- Components Table ---
    function setupSearch() {
        document.getElementById('componentSearch').addEventListener('input', (e) => {
            state.searchQuery = e.target.value.toLowerCase();
            state.currentPage = 1;
            renderComponentsTable();
        });

        document.getElementById('ecosystemFilter').addEventListener('change', (e) => {
            state.ecosystemFilter = e.target.value;
            state.currentPage = 1;
            renderComponentsTable();
        });

        document.getElementById('scopeFilter').addEventListener('change', (e) => {
            state.scopeFilter = e.target.value;
            state.currentPage = 1;
            renderComponentsTable();
        });

        document.getElementById('vulnSearch').addEventListener('input', (e) => {
            state.vulnSearchQuery = e.target.value.toLowerCase();
            renderVulnerabilities();
        });

        document.getElementById('severityFilter').addEventListener('change', (e) => {
            state.severityFilter = e.target.value;
            renderVulnerabilities();
        });
    }

    function setupTableSort() {
        document.querySelectorAll('.data-table .sortable').forEach(th => {
            th.addEventListener('click', () => {
                const col = th.dataset.sort;
                if (state.sortColumn === col) {
                    state.sortDirection = state.sortDirection === 'asc' ? 'desc' : 'asc';
                } else {
                    state.sortColumn = col;
                    state.sortDirection = 'asc';
                }
                renderComponentsTable();
            });
        });
    }

    function renderComponentsTable() {
        if (state.components.length === 0) {
            document.getElementById('componentsEmpty').style.display = 'flex';
            document.getElementById('componentsTable').style.display = 'none';
            return;
        }

        document.getElementById('componentsEmpty').style.display = 'none';
        document.getElementById('componentsTable').style.display = 'block';

        // Populate ecosystem filter
        const ecosystems = [...new Set(state.components.map(c => c.ecosystem))].sort();
        const ecoFilter = document.getElementById('ecosystemFilter');
        const currentEco = ecoFilter.value;
        ecoFilter.innerHTML = '<option value="">All Ecosystems</option>' +
            ecosystems.map(e => `<option value="${e}" ${e === currentEco ? 'selected' : ''}>${e}</option>`).join('');

        // Filter
        let filtered = state.components.filter(c => {
            if (state.searchQuery && !c.name.toLowerCase().includes(state.searchQuery)) return false;
            if (state.ecosystemFilter && c.ecosystem !== state.ecosystemFilter) return false;
            if (state.scopeFilter && c.scope !== state.scopeFilter) return false;
            return true;
        });

        // Sort
        filtered.sort((a, b) => {
            let aVal, bVal;
            switch (state.sortColumn) {
                case 'name': aVal = a.name.toLowerCase(); bVal = b.name.toLowerCase(); break;
                case 'version': aVal = a.version; bVal = b.version; break;
                case 'ecosystem': aVal = a.ecosystem; bVal = b.ecosystem; break;
                case 'scope': aVal = a.scope; bVal = b.scope; break;
                case 'license': aVal = a.license || ''; bVal = b.license || ''; break;
                case 'vulns':
                    aVal = (state.componentVulnMap.get(`${a.ecosystem}:${a.name}@${a.version}`) || []).length;
                    bVal = (state.componentVulnMap.get(`${b.ecosystem}:${b.name}@${b.version}`) || []).length;
                    break;
                default: aVal = a.name; bVal = b.name;
            }
            if (typeof aVal === 'string') {
                const cmp = aVal.localeCompare(bVal);
                return state.sortDirection === 'asc' ? cmp : -cmp;
            }
            return state.sortDirection === 'asc' ? aVal - bVal : bVal - aVal;
        });

        // Sort indicators
        document.querySelectorAll('.data-table .sortable').forEach(th => {
            th.classList.remove('sorted-asc', 'sorted-desc');
            if (th.dataset.sort === state.sortColumn) {
                th.classList.add(state.sortDirection === 'asc' ? 'sorted-asc' : 'sorted-desc');
            }
        });

        // Pagination
        const totalPages = Math.ceil(filtered.length / state.pageSize);
        const start = (state.currentPage - 1) * state.pageSize;
        const pageItems = filtered.slice(start, start + state.pageSize);

        // Render rows
        document.getElementById('componentsBody').innerHTML = pageItems.map(comp => {
            const key = `${comp.ecosystem}:${comp.name}@${comp.version}`;
            const vulns = state.componentVulnMap.get(key) || [];
            const vulnCount = vulns.length;

            return `
            <tr onclick="SBOMApp.showComponentDetail('${escapeAttr(key)}')">
                <td><span class="comp-name">${escapeHtml(comp.name)}</span></td>
                <td><span class="comp-version">${escapeHtml(comp.version)}</span></td>
                <td><span class="comp-ecosystem">${escapeHtml(comp.ecosystem)}</span></td>
                <td><span class="comp-scope">${escapeHtml(comp.scope)}</span></td>
                <td>${escapeHtml(comp.license || 'Unknown')}</td>
                <td>
                    <span class="vuln-count ${vulnCount > 0 ? 'vuln-count--affected' : 'vuln-count--clean'}">
                        ${vulnCount > 0 ? vulnCount + ' found' : 'Clean'}
                    </span>
                </td>
            </tr>`;
        }).join('');

        // Table info
        document.getElementById('tableInfo').textContent =
            `Showing ${start + 1}-${Math.min(start + state.pageSize, filtered.length)} of ${filtered.length} components`;

        // Pagination controls
        renderPagination(totalPages);
    }

    function renderPagination(totalPages) {
        const container = document.getElementById('pagination');
        if (totalPages <= 1) {
            container.innerHTML = '';
            return;
        }

        let html = '';
        html += `<button ${state.currentPage === 1 ? 'disabled' : ''} onclick="SBOMApp.goToPage(${state.currentPage - 1})">&laquo;</button>`;

        const maxVisible = 5;
        let startPage = Math.max(1, state.currentPage - Math.floor(maxVisible / 2));
        let endPage = Math.min(totalPages, startPage + maxVisible - 1);
        if (endPage - startPage < maxVisible - 1) {
            startPage = Math.max(1, endPage - maxVisible + 1);
        }

        if (startPage > 1) {
            html += `<button onclick="SBOMApp.goToPage(1)">1</button>`;
            if (startPage > 2) html += `<button disabled>...</button>`;
        }

        for (let i = startPage; i <= endPage; i++) {
            html += `<button class="${i === state.currentPage ? 'active' : ''}" onclick="SBOMApp.goToPage(${i})">${i}</button>`;
        }

        if (endPage < totalPages) {
            if (endPage < totalPages - 1) html += `<button disabled>...</button>`;
            html += `<button onclick="SBOMApp.goToPage(${totalPages})">${totalPages}</button>`;
        }

        html += `<button ${state.currentPage === totalPages ? 'disabled' : ''} onclick="SBOMApp.goToPage(${state.currentPage + 1})">&raquo;</button>`;

        container.innerHTML = html;
    }

    function goToPage(page) {
        state.currentPage = page;
        renderComponentsTable();
    }

    // --- Component Detail Modal ---
    function showComponentDetail(key) {
        const comp = state.components.find(c => `${c.ecosystem}:${c.name}@${c.version}` === key);
        if (!comp) return;

        const vulnIds = state.componentVulnMap.get(key) || [];
        const vulns = state.vulnerabilities.filter(v => vulnIds.includes(v.id));

        document.getElementById('modalCompName').textContent = comp.name;
        document.getElementById('modalCompBody').innerHTML = `
            <div class="modal-section">
                <div class="modal-section-title">Package Information</div>
                <div class="modal-field"><span class="modal-field-label">Name</span><span class="modal-field-value">${escapeHtml(comp.name)}</span></div>
                <div class="modal-field"><span class="modal-field-label">Version</span><span class="modal-field-value"><code>${escapeHtml(comp.version)}</code></span></div>
                <div class="modal-field"><span class="modal-field-label">Ecosystem</span><span class="modal-field-value">${escapeHtml(comp.ecosystem)}</span></div>
                <div class="modal-field"><span class="modal-field-label">Scope</span><span class="modal-field-value">${escapeHtml(comp.scope)}</span></div>
                <div class="modal-field"><span class="modal-field-label">License</span><span class="modal-field-value">${escapeHtml(comp.license || 'Unknown')}</span></div>
                <div class="modal-field"><span class="modal-field-label">Source File</span><span class="modal-field-value">${escapeHtml(comp.source)}</span></div>
            </div>
            <div class="modal-section">
                <div class="modal-section-title">Package URL (PURL)</div>
                <div style="background:var(--bg);padding:10px 14px;border-radius:var(--radius-sm);font-family:monospace;font-size:0.85rem;word-break:break-all">${escapeHtml(comp.purl)}</div>
            </div>
            ${comp.hash ? `
            <div class="modal-section">
                <div class="modal-section-title">Integrity Hash</div>
                <div style="background:var(--bg);padding:10px 14px;border-radius:var(--radius-sm);font-family:monospace;font-size:0.78rem;word-break:break-all">${escapeHtml(comp.hash)}</div>
            </div>` : ''}
            <div class="modal-section">
                <div class="modal-section-title">Vulnerabilities (${vulns.length})</div>
                ${vulns.length === 0 ? '<p style="color:var(--text-tertiary);font-size:0.93rem">No known vulnerabilities</p>' :
                vulns.map(v => `
                    <div style="padding:10px 0;border-bottom:1px solid var(--border-light);cursor:pointer" onclick="SBOMApp.closeModal('componentModal');SBOMApp.showVulnDetail('${v.id}')">
                        <span class="severity-badge severity-badge--${v.severity}" style="margin-right:8px">${v.severity}</span>
                        <strong>${escapeHtml(v.id)}</strong>
                        ${v.fixVersion ? `<span style="margin-left:8px;color:var(--accent);font-size:0.85rem">Fix: ${escapeHtml(v.fixVersion)}</span>` : ''}
                        <div style="font-size:0.85rem;color:var(--text-secondary);margin-top:4px">${escapeHtml(v.summary.substring(0, 150))}</div>
                    </div>`).join('')}
            </div>
        `;

        openModal('componentModal');
    }

    // --- Vulnerabilities View ---
    function renderVulnerabilities() {
        if (state.vulnerabilities.length === 0) {
            document.getElementById('vulnsEmpty').style.display = 'flex';
            document.getElementById('vulnList').style.display = 'none';
            return;
        }

        document.getElementById('vulnsEmpty').style.display = 'none';
        document.getElementById('vulnList').style.display = 'flex';

        let filtered = state.vulnerabilities.filter(v => {
            if (state.severityFilter && v.severity !== state.severityFilter) return false;
            if (state.vulnSearchQuery) {
                const q = state.vulnSearchQuery;
                const searchable = `${v.id} ${v.cves.join(' ')} ${v.affectedComponent} ${v.summary}`.toLowerCase();
                if (!searchable.includes(q)) return false;
            }
            return true;
        });

        document.getElementById('vulnList').innerHTML = filtered.map(v => `
            <div class="vuln-card" onclick="SBOMApp.showVulnDetail('${escapeAttr(v.id)}')">
                <div class="vuln-card-header">
                    <span class="severity-badge severity-badge--${v.severity}">${v.severity}</span>
                    <span class="vuln-card-id">${escapeHtml(v.id)}</span>
                    <span class="vuln-card-aliases">${v.cves.join(', ')}</span>
                </div>
                <div class="vuln-card-summary">${escapeHtml(v.summary.substring(0, 250))}</div>
                <div class="vuln-card-meta">
                    <span class="vuln-meta-item">Package: <strong>${escapeHtml(v.affectedComponent)}</strong></span>
                    <span class="vuln-meta-item">Version: <strong>${escapeHtml(v.affectedVersion)}</strong></span>
                    ${v.fixVersion ? `<span class="vuln-meta-item">Fix: <strong style="color:var(--accent)">${escapeHtml(v.fixVersion)}</strong></span>` : ''}
                    ${v.published ? `<span class="vuln-meta-item">Published: ${new Date(v.published).toLocaleDateString()}</span>` : ''}
                </div>
            </div>
        `).join('');
    }

    // --- Vulnerability Detail Modal ---
    function showVulnDetail(vulnId) {
        const vuln = state.vulnerabilities.find(v => v.id === vulnId);
        if (!vuln) return;

        document.getElementById('modalVulnName').textContent = vuln.id;
        document.getElementById('modalVulnBody').innerHTML = `
            <div class="modal-section">
                <div style="margin-bottom:16px">
                    <span class="severity-badge severity-badge--${vuln.severity}" style="font-size:0.85rem;padding:6px 14px">${vuln.severity}</span>
                    ${vuln.severityScore ? `<span style="margin-left:8px;font-weight:600">CVSS: ${vuln.severityScore}</span>` : ''}
                </div>
            </div>
            <div class="modal-section">
                <div class="modal-section-title">Summary</div>
                <p style="color:var(--text-secondary);line-height:1.7;font-size:0.93rem">${escapeHtml(vuln.summary)}</p>
            </div>
            ${vuln.cves.length > 0 ? `
            <div class="modal-section">
                <div class="modal-section-title">CVE Identifiers</div>
                <div style="display:flex;gap:8px;flex-wrap:wrap">
                    ${vuln.cves.map(cve => `<a href="https://nvd.nist.gov/vuln/detail/${cve}" target="_blank" rel="noopener" style="background:var(--bg);padding:4px 10px;border-radius:4px;font-size:0.85rem;font-weight:600">${cve}</a>`).join('')}
                </div>
            </div>` : ''}
            <div class="modal-section">
                <div class="modal-section-title">Affected Package</div>
                <div class="modal-field"><span class="modal-field-label">Package</span><span class="modal-field-value"><strong>${escapeHtml(vuln.affectedComponent)}</strong></span></div>
                <div class="modal-field"><span class="modal-field-label">Version</span><span class="modal-field-value"><code>${escapeHtml(vuln.affectedVersion)}</code></span></div>
                <div class="modal-field"><span class="modal-field-label">Ecosystem</span><span class="modal-field-value">${escapeHtml(vuln.affectedEcosystem)}</span></div>
                ${vuln.fixVersion ? `<div class="modal-field"><span class="modal-field-label">Fix Version</span><span class="modal-field-value" style="color:var(--accent);font-weight:700">${escapeHtml(vuln.fixVersion)}</span></div>` : ''}
            </div>
            ${vuln.references && vuln.references.length > 0 ? `
            <div class="modal-section">
                <div class="modal-section-title">References</div>
                <div style="display:flex;flex-direction:column;gap:6px">
                    ${vuln.references.slice(0, 10).map(r => `<a href="${escapeAttr(r.url)}" target="_blank" rel="noopener" style="font-size:0.85rem;word-break:break-all">${escapeHtml(r.url)}</a>`).join('')}
                </div>
            </div>` : ''}
            <div class="modal-section">
                <div class="modal-section-title">Metadata</div>
                <div class="modal-field"><span class="modal-field-label">OSV ID</span><span class="modal-field-value"><a href="https://osv.dev/vulnerability/${vuln.id}" target="_blank" rel="noopener">${escapeHtml(vuln.id)}</a></span></div>
                ${vuln.published ? `<div class="modal-field"><span class="modal-field-label">Published</span><span class="modal-field-value">${new Date(vuln.published).toLocaleDateString()}</span></div>` : ''}
                ${vuln.modified ? `<div class="modal-field"><span class="modal-field-label">Last Modified</span><span class="modal-field-value">${new Date(vuln.modified).toLocaleDateString()}</span></div>` : ''}
            </div>
        `;

        openModal('vulnModal');
    }

    // --- Export Functions ---
    function exportSPDX() {
        if (state.components.length === 0) return showToast('No data to export', 'warning');
        const spdx = SBOMGenerator.generateSPDX(state.projectName, state.projectVersion, state.components, state.vulnerabilities);
        Exporter.downloadJSON(spdx, `${state.projectName}-sbom-spdx.json`);
        showToast('SPDX 2.3 SBOM downloaded', 'success');
    }

    function exportCycloneDX() {
        if (state.components.length === 0) return showToast('No data to export', 'warning');
        const cdx = SBOMGenerator.generateCycloneDX(state.projectName, state.projectVersion, state.components, state.vulnerabilities);
        Exporter.downloadJSON(cdx, `${state.projectName}-sbom-cyclonedx.json`);
        showToast('CycloneDX 1.5 SBOM downloaded', 'success');
    }

    function exportCSV() {
        if (state.components.length === 0) return showToast('No data to export', 'warning');
        const csv = Exporter.exportComponentsCSV(state.components, state.componentVulnMap);
        Exporter.downloadCSV(csv, `${state.projectName}-components.csv`);
        showToast('Component CSV downloaded', 'success');
    }

    function exportVulnReport() {
        if (state.vulnerabilities.length === 0) return showToast('No vulnerabilities to export', 'warning');
        const report = Exporter.exportVulnerabilityReport(state.vulnerabilities, state.vulnSummary, state.projectName);
        Exporter.downloadJSON(report, `${state.projectName}-vulnerability-report.json`);
        showToast('Vulnerability report downloaded', 'success');
    }

    function exportHTMLReport() {
        if (state.components.length === 0) return showToast('No data to export', 'warning');
        const html = Exporter.generateHTMLReport(
            state.projectName, state.projectVersion, state.components,
            state.vulnerabilities, state.vulnSummary, state.riskScore
        );
        Exporter.downloadHTML(html, `${state.projectName}-sbom-report.html`);
        showToast('HTML report downloaded', 'success');
    }

    // --- Quick Downloads (Dashboard bar) ---
    function downloadCSV() {
        if (state.components.length === 0) return showToast('No data to export', 'warning');
        const csv = Exporter.exportFullScanCSV(state.components, state.vulnerabilities, state.componentVulnMap);
        Exporter.downloadCSV(csv, `${state.projectName}-scan-results.csv`);
        showToast('Full scan CSV downloaded', 'success');
    }

    function downloadHTML() {
        exportHTMLReport();
    }

    function downloadPDF() {
        if (state.components.length === 0) return showToast('No data to export', 'warning');
        try {
            Exporter.generatePDFReport(
                state.projectName, state.projectVersion, state.components,
                state.vulnerabilities, state.vulnSummary, state.riskScore
            );
            showToast('PDF report downloaded', 'success');
        } catch (err) {
            console.error('PDF generation error:', err);
            showToast('PDF generation failed: ' + err.message, 'error');
        }
    }

    // --- Export View ---
    function showExportView() {
        if (state.components.length === 0) {
            document.getElementById('exportEmpty').style.display = 'flex';
            document.getElementById('exportGrid').style.display = 'none';
        } else {
            document.getElementById('exportEmpty').style.display = 'none';
            document.getElementById('exportGrid').style.display = 'grid';
        }
    }

    // --- Modal Helpers ---
    function openModal(id) {
        document.getElementById(id).classList.add('active');
        document.body.style.overflow = 'hidden';
    }

    function closeModal(id) {
        document.getElementById(id).classList.remove('active');
        document.body.style.overflow = '';
    }

    // Close modal on overlay click
    document.addEventListener('click', (e) => {
        if (e.target.classList.contains('modal-overlay') && e.target.classList.contains('active')) {
            e.target.classList.remove('active');
            document.body.style.overflow = '';
        }
    });

    // Close modal on Escape
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            document.querySelectorAll('.modal-overlay.active').forEach(m => {
                m.classList.remove('active');
            });
            document.body.style.overflow = '';
        }
    });

    // --- Toast Notifications ---
    function showToast(message, type = 'info') {
        const container = document.getElementById('toastContainer');
        const toast = document.createElement('div');
        toast.className = `toast toast--${type}`;
        toast.innerHTML = `
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                ${type === 'success' ? '<path d="M22 11.08V12a10 10 0 11-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>' :
                  type === 'error' ? '<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>' :
                  type === 'warning' ? '<path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>' :
                  '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>'}
            </svg>
            <span>${escapeHtml(message)}</span>
        `;

        container.appendChild(toast);

        setTimeout(() => {
            toast.classList.add('toast-exit');
            setTimeout(() => toast.remove(), 300);
        }, 4000);
    }

    // --- Helpers ---
    function escapeHtml(str) {
        const div = document.createElement('div');
        div.textContent = str || '';
        return div.innerHTML;
    }

    function escapeAttr(str) {
        return (str || '').replace(/'/g, "\\'").replace(/"/g, '&quot;');
    }

    function formatBytes(bytes) {
        if (bytes === 0) return '0 B';
        const k = 1024;
        const sizes = ['B', 'KB', 'MB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
    }

    // --- Initialize on DOM ready ---
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    // Public API
    return {
        navigateTo,
        removeFile,
        showComponentDetail,
        showVulnDetail,
        closeModal,
        goToPage,
        exportSPDX,
        exportCycloneDX,
        exportCSV,
        exportVulnReport,
        exportHTMLReport,
        downloadCSV,
        downloadHTML,
        downloadPDF,
        showToast,
        getState: () => state,
    };
})();
