/**
 * SBOM Generator - Export Utilities
 * CSV (full scan), HTML report, PDF report (jsPDF), SPDX, CycloneDX
 */

const Exporter = (() => {
    'use strict';

    // ────────────────────────────────────────────
    //  Low-level download helpers
    // ────────────────────────────────────────────

    function downloadJSON(data, filename) {
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
        downloadBlob(blob, filename);
    }

    function downloadCSV(csvContent, filename) {
        const BOM = '\uFEFF';
        const blob = new Blob([BOM + csvContent], { type: 'text/csv;charset=utf-8' });
        downloadBlob(blob, filename);
    }

    function downloadHTML(htmlContent, filename) {
        const blob = new Blob([htmlContent], { type: 'text/html;charset=utf-8' });
        downloadBlob(blob, filename);
    }

    function downloadBlob(blob, filename) {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    }

    // ────────────────────────────────────────────
    //  CSV — full scan results (components + vulns)
    // ────────────────────────────────────────────

    function exportComponentsCSV(components, vulnMap) {
        const headers = [
            'Component Name',
            'Version',
            'Ecosystem',
            'Scope',
            'License',
            'Package URL (PURL)',
            'Vulnerability Count',
            'Source File',
        ];

        const rows = components.map(comp => {
            const key = `${comp.ecosystem}:${comp.name}@${comp.version}`;
            const vulnCount = (vulnMap.get(key) || []).length;
            return [
                esc(comp.name),
                esc(comp.version),
                esc(comp.ecosystem),
                esc(comp.scope),
                esc(comp.license || 'Unknown'),
                esc(comp.purl),
                vulnCount,
                esc(comp.source),
            ].join(',');
        });

        return [headers.join(','), ...rows].join('\n');
    }

    /**
     * Full scan CSV — two sheets merged:
     *   Sheet 1 rows: components with vuln counts
     *   Sheet 2 rows: every vulnerability with details
     */
    function exportFullScanCSV(components, vulnerabilities, vulnMap) {
        // ── Section 1: Components ──
        const compHeaders = [
            'Component',
            'Version',
            'Ecosystem',
            'Scope',
            'PURL',
            'Vulnerabilities',
            'Source File',
        ];
        const compRows = components.map(c => {
            const key = `${c.ecosystem}:${c.name}@${c.version}`;
            const cnt = (vulnMap.get(key) || []).length;
            return [esc(c.name), esc(c.version), esc(c.ecosystem), esc(c.scope), esc(c.purl), cnt, esc(c.source)].join(',');
        });

        // ── Section 2: Vulnerabilities ──
        const vulnHeaders = [
            'Vuln ID',
            'CVE',
            'Severity',
            'CVSS Score',
            'Affected Package',
            'Affected Version',
            'Fix Version',
            'Ecosystem',
            'Published',
            'Summary',
        ];
        const vulnRows = vulnerabilities.map(v => [
            esc(v.id),
            esc(v.cves.join(' | ')),
            esc(v.severity),
            v.severityScore || '',
            esc(v.affectedComponent),
            esc(v.affectedVersion),
            esc(v.fixVersion || 'No fix available'),
            esc(v.affectedEcosystem),
            v.published ? new Date(v.published).toLocaleDateString() : '',
            esc(v.summary.substring(0, 500)),
        ].join(','));

        return [
            '=== COMPONENTS ===',
            compHeaders.join(','),
            ...compRows,
            '',
            '=== VULNERABILITIES ===',
            vulnHeaders.join(','),
            ...vulnRows,
        ].join('\n');
    }

    // ────────────────────────────────────────────
    //  Vulnerability Report (JSON)
    // ────────────────────────────────────────────

    function exportVulnerabilityReport(vulnerabilities, summary, projectName) {
        return {
            reportMetadata: {
                title: 'Vulnerability Assessment Report',
                project: projectName,
                generatedAt: new Date().toISOString(),
                tool: 'SBOM Generator & Analyzer v1.0.0',
                dataSource: 'Google OSV (Open Source Vulnerabilities)',
            },
            summary: {
                totalVulnerabilities: summary.total,
                critical: summary.critical,
                high: summary.high,
                medium: summary.medium,
                low: summary.low,
            },
            vulnerabilities: vulnerabilities.map(v => ({
                id: v.id,
                cves: v.cves,
                severity: v.severity,
                score: v.severityScore,
                summary: v.summary,
                affectedPackage: v.affectedComponent,
                affectedVersion: v.affectedVersion,
                ecosystem: v.affectedEcosystem,
                fixVersion: v.fixVersion || 'No fix available',
                published: v.published,
                references: (v.references || []).map(r => ({ type: r.type, url: r.url })),
            })),
        };
    }

    // ────────────────────────────────────────────
    //  HTML Report
    // ────────────────────────────────────────────

    function generateHTMLReport(projectName, projectVersion, components, vulnerabilities, summary, riskScore) {
        const riskLevel = VulnScanner.getRiskLevel(riskScore);
        const timestamp = new Date().toLocaleString();

        const sC = { CRITICAL: '#d50000', HIGH: '#ff6d00', MEDIUM: '#f9a825', LOW: '#2e7d32', UNKNOWN: '#9e9e9e' };
        const rC = { 'risk--critical': '#d50000', 'risk--high': '#ff6d00', 'risk--medium': '#f9a825', 'risk--low': '#2e7d32', 'risk--none': '#00bfa5' };

        const ecoCounts = {};
        components.forEach(c => { ecoCounts[c.ecosystem] = (ecoCounts[c.ecosystem] || 0) + 1; });

        const affectedNames = new Set(vulnerabilities.map(v => v.affectedComponent));
        const cleanCount = components.filter(c => !affectedNames.has(c.name)).length;

        return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SBOM Report - ${h(projectName)}</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',-apple-system,BlinkMacSystemFont,sans-serif;color:#1a1a2e;line-height:1.6;background:#fff}
.container{max-width:1000px;margin:0 auto;padding:40px}
.header{text-align:center;margin-bottom:48px;padding-bottom:32px;border-bottom:3px solid #1a73e8}
.header h1{font-size:28px;font-weight:800;color:#0a1628;margin-bottom:4px}
.header .subtitle{color:#5f6368;font-size:16px}
.header .meta{margin-top:16px;font-size:13px;color:#9aa0a6}
.section{margin-bottom:36px}
.section-title{font-size:18px;font-weight:700;color:#0a1628;margin-bottom:16px;padding-bottom:8px;border-bottom:2px solid #e1e5eb}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:32px}
.stat{background:#f5f7fa;border-radius:10px;padding:20px;text-align:center}
.stat-value{font-size:32px;font-weight:800}
.stat-label{font-size:12px;color:#5f6368;text-transform:uppercase;letter-spacing:.05em;margin-top:4px}
.risk-banner{display:flex;align-items:center;gap:24px;padding:24px;border-radius:12px;background:#f5f7fa;margin-bottom:32px}
.risk-score-display{font-size:48px;font-weight:800;min-width:80px;text-align:center}
.risk-info h3{font-size:16px;font-weight:700}
.risk-info p{color:#5f6368;font-size:14px;margin-top:4px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{background:#f5f7fa;padding:10px 12px;text-align:left;font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:#5f6368;border-bottom:2px solid #e1e5eb}
td{padding:10px 12px;border-bottom:1px solid #f0f2f5}
tr:hover td{background:#fafbfc}
.badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;text-transform:uppercase;color:#fff}
.vuln-card{border:1px solid #e1e5eb;border-radius:10px;padding:16px;margin-bottom:12px;page-break-inside:avoid}
.vuln-card-header{display:flex;align-items:center;gap:10px;margin-bottom:8px}
.vuln-card-id{font-weight:700;font-size:14px}
.vuln-card-summary{color:#5f6368;font-size:13px}
.vuln-card-meta{display:flex;gap:16px;margin-top:8px;font-size:12px;color:#9aa0a6;flex-wrap:wrap}
.footer{text-align:center;margin-top:48px;padding-top:24px;border-top:1px solid #e1e5eb;font-size:12px;color:#9aa0a6}
@media print{.container{padding:20px}.stats{grid-template-columns:repeat(2,1fr)}}
</style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>Software Bill of Materials Report</h1>
        <div class="subtitle">${h(projectName)} v${h(projectVersion)}</div>
        <div class="meta">Generated on ${timestamp} | SBOM Generator & Analyzer v1.0.0</div>
    </div>
    <div class="risk-banner">
        <div class="risk-score-display" style="color:${rC[riskLevel.class]}">${riskScore}</div>
        <div class="risk-info">
            <h3 style="color:${rC[riskLevel.class]}">${riskLevel.label}</h3>
            <p>Based on ${summary.total} vulnerabilities found across ${components.length} components</p>
        </div>
    </div>
    <div class="stats">
        <div class="stat"><div class="stat-value" style="color:#1a73e8">${components.length}</div><div class="stat-label">Components</div></div>
        <div class="stat"><div class="stat-value" style="color:${summary.total > 0 ? '#d50000' : '#2e7d32'}">${summary.total}</div><div class="stat-label">Vulnerabilities</div></div>
        <div class="stat"><div class="stat-value" style="color:#d50000">${summary.critical + summary.high}</div><div class="stat-label">Critical / High</div></div>
        <div class="stat"><div class="stat-value" style="color:#2e7d32">${cleanCount}</div><div class="stat-label">Clean Components</div></div>
    </div>
    <div class="section">
        <div class="section-title">Severity Breakdown</div>
        <div class="stats">
            <div class="stat"><div class="stat-value" style="color:${sC.CRITICAL}">${summary.critical}</div><div class="stat-label">Critical</div></div>
            <div class="stat"><div class="stat-value" style="color:${sC.HIGH}">${summary.high}</div><div class="stat-label">High</div></div>
            <div class="stat"><div class="stat-value" style="color:${sC.MEDIUM}">${summary.medium}</div><div class="stat-label">Medium</div></div>
            <div class="stat"><div class="stat-value" style="color:${sC.LOW}">${summary.low}</div><div class="stat-label">Low</div></div>
        </div>
    </div>
    <div class="section">
        <div class="section-title">Ecosystem Distribution</div>
        <table>
            <thead><tr><th>Ecosystem</th><th>Components</th><th>Percentage</th></tr></thead>
            <tbody>${Object.entries(ecoCounts).map(([eco, count]) => `<tr><td><strong>${h(eco)}</strong></td><td>${count}</td><td>${((count / components.length) * 100).toFixed(1)}%</td></tr>`).join('')}</tbody>
        </table>
    </div>
    ${vulnerabilities.length > 0 ? `
    <div class="section">
        <div class="section-title">Vulnerabilities (${vulnerabilities.length})</div>
        ${vulnerabilities.map(v => `
        <div class="vuln-card">
            <div class="vuln-card-header">
                <span class="badge" style="background:${sC[v.severity] || '#9e9e9e'}">${v.severity}</span>
                <span class="vuln-card-id">${h(v.id)}</span>
                ${v.cves.length > 0 ? `<span style="color:#9aa0a6;font-size:12px">${v.cves.join(', ')}</span>` : ''}
            </div>
            <div class="vuln-card-summary">${h(v.summary.substring(0, 400))}</div>
            <div class="vuln-card-meta">
                <span>Package: <strong>${h(v.affectedComponent)}</strong> ${h(v.affectedVersion)}</span>
                ${v.fixVersion ? `<span>Fix: <strong>${h(v.fixVersion)}</strong></span>` : ''}
                ${v.published ? `<span>Published: ${new Date(v.published).toLocaleDateString()}</span>` : ''}
            </div>
        </div>`).join('')}
    </div>` : ''}
    <div class="section">
        <div class="section-title">Full Component List (${components.length})</div>
        <table>
            <thead><tr><th>Component</th><th>Version</th><th>Ecosystem</th><th>Scope</th></tr></thead>
            <tbody>${components.map(c => `<tr><td><strong>${h(c.name)}</strong></td><td><code>${h(c.version)}</code></td><td>${h(c.ecosystem)}</td><td>${h(c.scope)}</td></tr>`).join('')}</tbody>
        </table>
    </div>
    <div class="footer">
        <p>Generated by SBOM Generator & Analyzer v1.0.0</p>
        <p>Vulnerability data sourced from Google OSV (osv.dev). Always verify findings with authoritative sources.</p>
    </div>
</div>
</body>
</html>`;
    }

    // ────────────────────────────────────────────
    //  PDF Report  (jsPDF + jsPDF-AutoTable)
    // ────────────────────────────────────────────

    function generatePDFReport(projectName, projectVersion, components, vulnerabilities, summary, riskScore) {
        const { jsPDF } = window.jspdf;
        const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
        const pageW = doc.internal.pageSize.getWidth();
        const margin = 16;
        const contentW = pageW - margin * 2;
        let y = margin;

        const colors = {
            primary:  [26, 115, 232],
            dark:     [10, 22, 40],
            text:     [26, 26, 46],
            muted:    [95, 99, 104],
            critical: [213, 0, 0],
            high:     [255, 109, 0],
            medium:   [249, 168, 37],
            low:      [46, 125, 50],
            accent:   [0, 191, 165],
            bg:       [245, 247, 250],
            white:    [255, 255, 255],
        };

        const sevColor = (s) => colors[s.toLowerCase()] || colors.muted;
        const riskLevel = VulnScanner.getRiskLevel(riskScore);
        const affectedNames = new Set(vulnerabilities.map(v => v.affectedComponent));
        const cleanCount = components.filter(c => !affectedNames.has(c.name)).length;
        const timestamp = new Date().toLocaleString();

        // ── Helper: add new page if needed ──
        function checkPage(needed) {
            if (y + needed > doc.internal.pageSize.getHeight() - 20) {
                doc.addPage();
                y = margin;
            }
        }

        // ── Title Bar ──
        doc.setFillColor(...colors.dark);
        doc.rect(0, 0, pageW, 38, 'F');
        doc.setTextColor(...colors.white);
        doc.setFontSize(20);
        doc.setFont(undefined, 'bold');
        doc.text('SBOM Report', margin, 16);
        doc.setFontSize(11);
        doc.setFont(undefined, 'normal');
        doc.text(`${projectName}  v${projectVersion}`, margin, 24);
        doc.setFontSize(8);
        doc.setTextColor(168, 178, 193);
        doc.text(`Generated ${timestamp}  |  SBOM Generator & Analyzer v1.0.0`, margin, 32);
        y = 48;

        // ── Risk Score Banner ──
        doc.setFillColor(...colors.bg);
        doc.roundedRect(margin, y, contentW, 24, 3, 3, 'F');
        const riskColor = riskScore >= 75 ? colors.critical : riskScore >= 50 ? colors.high : riskScore >= 25 ? colors.medium : riskScore > 0 ? colors.low : colors.accent;
        doc.setFontSize(28);
        doc.setFont(undefined, 'bold');
        doc.setTextColor(...riskColor);
        doc.text(String(riskScore), margin + 8, y + 17);
        doc.setFontSize(13);
        doc.text(riskLevel.label, margin + 30, y + 12);
        doc.setFontSize(9);
        doc.setFont(undefined, 'normal');
        doc.setTextColor(...colors.muted);
        doc.text(`Based on ${summary.total} vulnerabilities across ${components.length} components`, margin + 30, y + 19);
        y += 32;

        // ── Summary Stats ──
        const statW = (contentW - 9) / 4;
        const statData = [
            { val: components.length, label: 'Components', color: colors.primary },
            { val: summary.total, label: 'Vulnerabilities', color: summary.total > 0 ? colors.critical : colors.low },
            { val: summary.critical + summary.high, label: 'Critical / High', color: colors.critical },
            { val: cleanCount, label: 'Clean', color: colors.low },
        ];
        statData.forEach((s, i) => {
            const sx = margin + i * (statW + 3);
            doc.setFillColor(...colors.bg);
            doc.roundedRect(sx, y, statW, 20, 2, 2, 'F');
            doc.setFontSize(18);
            doc.setFont(undefined, 'bold');
            doc.setTextColor(...s.color);
            doc.text(String(s.val), sx + statW / 2, y + 11, { align: 'center' });
            doc.setFontSize(7);
            doc.setFont(undefined, 'normal');
            doc.setTextColor(...colors.muted);
            doc.text(s.label.toUpperCase(), sx + statW / 2, y + 17, { align: 'center' });
        });
        y += 28;

        // ── Severity Breakdown ──
        doc.setFontSize(12);
        doc.setFont(undefined, 'bold');
        doc.setTextColor(...colors.dark);
        doc.text('Severity Breakdown', margin, y);
        y += 6;
        // Bar chart
        const barData = [
            { label: 'Critical', val: summary.critical, color: colors.critical },
            { label: 'High', val: summary.high, color: colors.high },
            { label: 'Medium', val: summary.medium, color: colors.medium },
            { label: 'Low', val: summary.low, color: colors.low },
        ];
        const maxVal = Math.max(1, ...barData.map(b => b.val));
        barData.forEach((b) => {
            doc.setFontSize(8);
            doc.setFont(undefined, 'normal');
            doc.setTextColor(...colors.text);
            doc.text(b.label, margin, y + 4);
            const barX = margin + 22;
            const barMaxW = contentW - 38;
            const barW = Math.max(1, (b.val / maxVal) * barMaxW);
            doc.setFillColor(...colors.bg);
            doc.roundedRect(barX, y, barMaxW, 5, 1, 1, 'F');
            doc.setFillColor(...b.color);
            doc.roundedRect(barX, y, barW, 5, 1, 1, 'F');
            doc.setTextColor(...b.color);
            doc.setFont(undefined, 'bold');
            doc.text(String(b.val), barX + barMaxW + 2, y + 4);
            y += 8;
        });
        y += 6;

        // ── Ecosystem Distribution Table ──
        checkPage(30);
        doc.setFontSize(12);
        doc.setFont(undefined, 'bold');
        doc.setTextColor(...colors.dark);
        doc.text('Ecosystem Distribution', margin, y);
        y += 4;
        const ecoCounts = {};
        components.forEach(c => { ecoCounts[c.ecosystem] = (ecoCounts[c.ecosystem] || 0) + 1; });
        doc.autoTable({
            startY: y,
            margin: { left: margin, right: margin },
            head: [['Ecosystem', 'Components', 'Percentage']],
            body: Object.entries(ecoCounts).map(([eco, cnt]) => [eco, cnt, ((cnt / components.length) * 100).toFixed(1) + '%']),
            styles: { fontSize: 9, cellPadding: 3, font: 'helvetica' },
            headStyles: { fillColor: colors.bg, textColor: colors.muted, fontStyle: 'bold', lineWidth: 0 },
            alternateRowStyles: { fillColor: [252, 253, 254] },
            theme: 'plain',
        });
        y = doc.lastAutoTable.finalY + 10;

        // ── Vulnerabilities Table ──
        if (vulnerabilities.length > 0) {
            checkPage(30);
            doc.setFontSize(12);
            doc.setFont(undefined, 'bold');
            doc.setTextColor(...colors.dark);
            doc.text(`Vulnerabilities (${vulnerabilities.length})`, margin, y);
            y += 4;

            doc.autoTable({
                startY: y,
                margin: { left: margin, right: margin },
                head: [['Severity', 'ID', 'CVE', 'Package', 'Version', 'Fix', 'Summary']],
                body: vulnerabilities.map(v => [
                    v.severity,
                    v.id,
                    v.cves[0] || '-',
                    v.affectedComponent,
                    v.affectedVersion,
                    v.fixVersion || '-',
                    v.summary.substring(0, 80),
                ]),
                styles: { fontSize: 7, cellPadding: 2.5, font: 'helvetica', overflow: 'linebreak' },
                headStyles: { fillColor: colors.dark, textColor: colors.white, fontStyle: 'bold' },
                columnStyles: {
                    0: { cellWidth: 16, fontStyle: 'bold' },
                    1: { cellWidth: 24 },
                    2: { cellWidth: 22 },
                    3: { cellWidth: 26 },
                    4: { cellWidth: 14 },
                    5: { cellWidth: 14 },
                    6: { cellWidth: 'auto' },
                },
                didParseCell: (data) => {
                    if (data.section === 'body' && data.column.index === 0) {
                        const sev = data.cell.raw;
                        const c = sevColor(sev);
                        data.cell.styles.textColor = c;
                    }
                },
                theme: 'grid',
            });
            y = doc.lastAutoTable.finalY + 10;
        }

        // ── Components Table ──
        checkPage(30);
        doc.setFontSize(12);
        doc.setFont(undefined, 'bold');
        doc.setTextColor(...colors.dark);
        doc.text(`Components (${components.length})`, margin, y);
        y += 4;

        doc.autoTable({
            startY: y,
            margin: { left: margin, right: margin },
            head: [['Component', 'Version', 'Ecosystem', 'Scope', 'PURL']],
            body: components.map(c => [c.name, c.version, c.ecosystem, c.scope, c.purl]),
            styles: { fontSize: 7, cellPadding: 2.5, font: 'helvetica', overflow: 'linebreak' },
            headStyles: { fillColor: colors.dark, textColor: colors.white, fontStyle: 'bold' },
            columnStyles: {
                0: { cellWidth: 35, fontStyle: 'bold' },
                1: { cellWidth: 18 },
                2: { cellWidth: 18 },
                3: { cellWidth: 18 },
                4: { cellWidth: 'auto' },
            },
            theme: 'grid',
        });
        y = doc.lastAutoTable.finalY + 10;

        // ── Footer on every page ──
        const totalPages = doc.internal.getNumberOfPages();
        for (let i = 1; i <= totalPages; i++) {
            doc.setPage(i);
            const pageH = doc.internal.pageSize.getHeight();
            doc.setFontSize(7);
            doc.setFont(undefined, 'normal');
            doc.setTextColor(...colors.muted);
            doc.text('SBOM Generator & Analyzer v1.0.0  |  Vulnerability data from Google OSV (osv.dev)', margin, pageH - 8);
            doc.text(`Page ${i} of ${totalPages}`, pageW - margin, pageH - 8, { align: 'right' });
            // thin accent line
            doc.setDrawColor(...colors.primary);
            doc.setLineWidth(0.5);
            doc.line(margin, pageH - 12, pageW - margin, pageH - 12);
        }

        doc.save(`${projectName}-sbom-report.pdf`);
    }

    // ────────────────────────────────────────────
    //  Helpers
    // ────────────────────────────────────────────

    function esc(field) {
        const str = String(field || '');
        if (str.includes(',') || str.includes('"') || str.includes('\n')) {
            return '"' + str.replace(/"/g, '""') + '"';
        }
        return str;
    }

    function h(str) {
        const div = document.createElement('div');
        div.textContent = str || '';
        return div.innerHTML;
    }

    return {
        downloadJSON,
        downloadCSV,
        downloadHTML,
        exportComponentsCSV,
        exportFullScanCSV,
        exportVulnerabilityReport,
        generateHTMLReport,
        generatePDFReport,
    };
})();
