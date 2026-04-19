/**
 * SBOM Generator - Vulnerability Scanner
 * Client-side integration with Google OSV (Open Source Vulnerabilities) API
 * https://osv.dev/
 *
 * Strategy:
 *   1. POST /querybatch  — discover which components have vulns (returns only id+modified)
 *   2. GET  /vulns/{id}  — fetch full details for each unique vulnerability
 */

const VulnScanner = (() => {
    'use strict';

    const OSV_API = 'https://api.osv.dev/v1';
    const BATCH_SIZE = 50;
    const DETAIL_CONCURRENCY = 8; // parallel detail fetches
    const RATE_LIMIT_DELAY = 250;

    const ECOSYSTEM_MAP = {
        'npm': 'npm',
        'PyPI': 'PyPI',
        'Go': 'Go',
        'Maven': 'Maven',
        'crates.io': 'crates.io',
        'RubyGems': 'RubyGems',
        'Packagist': 'Packagist',
        'NuGet': 'NuGet',
        'Pub': 'Pub',
    };

    // Normalize severity strings from different databases
    const SEVERITY_NORMALIZE = {
        'CRITICAL': 'CRITICAL',
        'HIGH': 'HIGH',
        'MODERATE': 'MEDIUM',   // GitHub uses MODERATE
        'MEDIUM': 'MEDIUM',
        'LOW': 'LOW',
        'INFORMATIONAL': 'LOW',
    };

    /**
     * Fetch full vulnerability details by ID
     */
    async function fetchVulnDetail(vulnId) {
        try {
            const res = await fetch(`${OSV_API}/vulns/${encodeURIComponent(vulnId)}`);
            if (!res.ok) {
                console.warn(`Failed to fetch ${vulnId}: ${res.status}`);
                return null;
            }
            return await res.json();
        } catch (err) {
            console.warn(`Error fetching ${vulnId}:`, err.message);
            return null;
        }
    }

    /**
     * Fetch full details for many vuln IDs with concurrency control
     */
    async function fetchAllVulnDetails(vulnIds, onProgress) {
        const cache = new Map();
        const ids = [...new Set(vulnIds)]; // deduplicate
        let completed = 0;

        // Process in concurrent chunks
        for (let i = 0; i < ids.length; i += DETAIL_CONCURRENCY) {
            const chunk = ids.slice(i, i + DETAIL_CONCURRENCY);
            const results = await Promise.all(chunk.map(id => fetchVulnDetail(id)));
            for (let j = 0; j < chunk.length; j++) {
                if (results[j]) {
                    cache.set(chunk[j], results[j]);
                }
            }
            completed += chunk.length;
            if (onProgress) onProgress(completed, ids.length);

            // Small delay between chunks to avoid rate limiting
            if (i + DETAIL_CONCURRENCY < ids.length) {
                await sleep(100);
            }
        }

        return cache;
    }

    /**
     * Batch scan: discover vulns for components via querybatch
     * Returns Map<componentKey, vulnId[]>
     */
    async function batchDiscover(components, onProgress) {
        const results = new Map(); // component key -> vulnId[]
        const batches = [];

        const queries = components.map(comp => {
            const ecosystem = ECOSYSTEM_MAP[comp.ecosystem];
            if (!ecosystem) return null;

            const query = { package: { name: comp.name, ecosystem } };
            if (comp.version && comp.version !== '*' && !comp.version.includes(',')) {
                query.version = comp.version;
            }
            return query;
        });

        for (let i = 0; i < queries.length; i += BATCH_SIZE) {
            batches.push({ queries: queries.slice(i, i + BATCH_SIZE), startIdx: i });
        }

        let processed = 0;

        for (const batch of batches) {
            const validQueries = [];
            const queryIndices = [];

            for (let i = 0; i < batch.queries.length; i++) {
                if (batch.queries[i]) {
                    validQueries.push(batch.queries[i]);
                    queryIndices.push(batch.startIdx + i);
                }
            }

            if (validQueries.length === 0) {
                processed += batch.queries.length;
                if (onProgress) onProgress(processed, components.length);
                continue;
            }

            try {
                const response = await fetch(`${OSV_API}/querybatch`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ queries: validQueries }),
                });

                if (response.ok) {
                    const data = await response.json();
                    const batchResults = data.results || [];

                    for (let i = 0; i < batchResults.length; i++) {
                        const compIdx = queryIndices[i];
                        const comp = components[compIdx];
                        // querybatch returns only {id, modified} stubs
                        const vulnStubs = batchResults[i].vulns || [];
                        const vulnIds = vulnStubs.map(v => v.id);
                        const key = `${comp.ecosystem}:${comp.name}@${comp.version}`;
                        results.set(key, vulnIds);
                    }
                } else {
                    console.warn(`Batch query failed: ${response.status}, falling back to individual queries`);
                    for (const idx of queryIndices) {
                        const comp = components[idx];
                        const vulns = await scanComponentSingle(comp);
                        const key = `${comp.ecosystem}:${comp.name}@${comp.version}`;
                        results.set(key, vulns.map(v => v.id));
                    }
                }
            } catch (err) {
                console.warn('Batch query error:', err.message);
                for (const idx of queryIndices) {
                    const comp = components[idx];
                    try {
                        const vulns = await scanComponentSingle(comp);
                        const key = `${comp.ecosystem}:${comp.name}@${comp.version}`;
                        results.set(key, vulns.map(v => v.id));
                    } catch (_) {
                        // skip
                    }
                }
            }

            processed += batch.queries.length;
            if (onProgress) onProgress(processed, components.length);

            if (batches.indexOf(batch) < batches.length - 1) {
                await sleep(RATE_LIMIT_DELAY);
            }
        }

        return results;
    }

    /**
     * Single-component query (fallback) — returns full vuln objects
     */
    async function scanComponentSingle(component) {
        const ecosystem = ECOSYSTEM_MAP[component.ecosystem];
        if (!ecosystem) return [];

        const body = { package: { name: component.name, ecosystem } };
        if (component.version && component.version !== '*' && !component.version.includes(',')) {
            body.version = component.version;
        }

        try {
            const response = await fetch(`${OSV_API}/query`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body),
            });
            if (!response.ok) return [];
            const data = await response.json();
            return data.vulns || [];
        } catch (_) {
            return [];
        }
    }

    /**
     * Full scan pipeline:
     *   1. Batch discover vuln IDs per component
     *   2. Fetch full details for all unique IDs
     *   Returns { componentVulnMap, vulnDetailCache }
     */
    async function batchScan(components, onProgress) {
        // Phase 1: discover
        const componentVulnIds = await batchDiscover(components, (done, total) => {
            const pct = Math.round((done / total) * 50);
            if (onProgress) onProgress(pct, 100);
        });

        // Collect all unique vuln IDs
        const allVulnIds = new Set();
        for (const ids of componentVulnIds.values()) {
            for (const id of ids) allVulnIds.add(id);
        }

        if (allVulnIds.size === 0) {
            // No vulns found — return empty map in expected format
            const emptyResults = new Map();
            for (const comp of components) {
                const key = `${comp.ecosystem}:${comp.name}@${comp.version}`;
                emptyResults.set(key, []);
            }
            if (onProgress) onProgress(100, 100);
            return emptyResults;
        }

        // Phase 2: fetch full details
        const vulnCache = await fetchAllVulnDetails([...allVulnIds], (done, total) => {
            const pct = 50 + Math.round((done / total) * 50);
            if (onProgress) onProgress(pct, 100);
        });

        // Build final results: Map<componentKey, fullVulnObject[]>
        const results = new Map();
        for (const comp of components) {
            const key = `${comp.ecosystem}:${comp.name}@${comp.version}`;
            const ids = componentVulnIds.get(key) || [];
            const fullVulns = ids
                .map(id => vulnCache.get(id))
                .filter(Boolean);
            results.set(key, fullVulns);
        }

        return results;
    }

    /**
     * Get severity from a full OSV vulnerability object
     */
    function getSeverity(vuln) {
        // 1. Try database_specific.severity (GitHub, npm, etc. put it here)
        if (vuln.database_specific) {
            const raw = vuln.database_specific.severity
                      || vuln.database_specific.cvss?.severity;
            if (raw) {
                const normalized = SEVERITY_NORMALIZE[raw.toUpperCase()];
                if (normalized) return normalized;
            }
        }

        // 2. Try CVSS vectors in severity[]
        if (vuln.severity && vuln.severity.length > 0) {
            for (const sev of vuln.severity) {
                if (sev.score) {
                    const score = estimateCVSSScore(sev.score);
                    if (score >= 9.0) return 'CRITICAL';
                    if (score >= 7.0) return 'HIGH';
                    if (score >= 4.0) return 'MEDIUM';
                    return 'LOW';
                }
            }
        }

        // 3. Try ecosystem_specific.severity
        if (vuln.ecosystem_specific && vuln.ecosystem_specific.severity) {
            const normalized = SEVERITY_NORMALIZE[vuln.ecosystem_specific.severity.toUpperCase()];
            if (normalized) return normalized;
        }

        // 4. If it has affected data, default to MEDIUM rather than UNKNOWN
        if (vuln.affected && vuln.affected.length > 0) {
            return 'MEDIUM';
        }

        return 'UNKNOWN';
    }

    /**
     * Estimate CVSS score from CVSS v3 vector string
     */
    function estimateCVSSScore(vector) {
        if (!vector) return 5.0;

        let score = 3.0;
        const parts = vector.toUpperCase().split('/');

        for (const part of parts) {
            switch (part) {
                case 'AV:N': score += 1.5; break;
                case 'AV:A': score += 0.8; break;
                case 'AV:L': score += 0.3; break;
                case 'AV:P': score += 0.1; break;
                case 'AC:L': score += 0.8; break;
                case 'AC:H': score += 0.2; break;
                case 'PR:N': score += 0.8; break;
                case 'PR:L': score += 0.3; break;
                case 'PR:H': score += 0.1; break;
                case 'UI:N': score += 0.6; break;
                case 'UI:R': score += 0.1; break;
                case 'S:C':  score += 0.5; break;
                case 'C:H':  score += 0.6; break;
                case 'C:L':  score += 0.2; break;
                case 'I:H':  score += 0.6; break;
                case 'I:L':  score += 0.2; break;
                case 'A:H':  score += 0.6; break;
                case 'A:L':  score += 0.2; break;
            }
        }

        return Math.min(10.0, Math.round(score * 10) / 10);
    }

    /**
     * Get fix version from vulnerability data
     */
    function getFixVersion(vuln, packageName) {
        if (!vuln.affected) return null;

        for (const aff of vuln.affected) {
            if (aff.package && aff.package.name === packageName) {
                if (aff.ranges) {
                    for (const range of aff.ranges) {
                        if (range.events) {
                            for (const event of range.events) {
                                if (event.fixed) return event.fixed;
                            }
                        }
                    }
                }
            }
        }
        return null;
    }

    /**
     * Get CVE aliases from vulnerability
     */
    function getCVEAliases(vuln) {
        const aliases = [];
        if (vuln.aliases) {
            for (const alias of vuln.aliases) {
                if (alias.startsWith('CVE-')) {
                    aliases.push(alias);
                }
            }
        }
        if (vuln.id && vuln.id.startsWith('CVE-') && !aliases.includes(vuln.id)) {
            aliases.unshift(vuln.id);
        }
        return aliases;
    }

    /**
     * Process scan results into a structured format
     */
    function processResults(components, scanResults) {
        const vulnerabilities = [];
        const componentVulnMap = new Map();
        const seenVulns = new Set();

        for (const comp of components) {
            const key = `${comp.ecosystem}:${comp.name}@${comp.version}`;
            const vulns = scanResults.get(key) || [];
            const vulnIds = [];

            for (const vuln of vulns) {
                if (!seenVulns.has(vuln.id)) {
                    seenVulns.add(vuln.id);

                    const severity = getSeverity(vuln);
                    const cves = getCVEAliases(vuln);
                    const fixVersion = getFixVersion(vuln, comp.name);

                    vulnerabilities.push({
                        id: vuln.id,
                        aliases: vuln.aliases || [],
                        cves,
                        summary: vuln.summary || vuln.details || 'No description available',
                        details: vuln.details || '',
                        severity,
                        severityScore: vuln.severity ? estimateCVSSScore(vuln.severity[0]?.score) : null,
                        published: vuln.published || '',
                        modified: vuln.modified || '',
                        affected: vuln.affected || [],
                        references: vuln.references || [],
                        fixVersion,
                        affectedComponent: comp.name,
                        affectedEcosystem: comp.ecosystem,
                        affectedVersion: comp.version,
                        databaseSpecific: vuln.database_specific || {},
                    });
                }

                vulnIds.push(vuln.id);
            }

            componentVulnMap.set(key, vulnIds);
        }

        // Sort by severity
        const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4 };
        vulnerabilities.sort((a, b) => (severityOrder[a.severity] || 4) - (severityOrder[b.severity] || 4));

        return {
            vulnerabilities,
            componentVulnMap,
            summary: {
                total: vulnerabilities.length,
                critical: vulnerabilities.filter(v => v.severity === 'CRITICAL').length,
                high: vulnerabilities.filter(v => v.severity === 'HIGH').length,
                medium: vulnerabilities.filter(v => v.severity === 'MEDIUM').length,
                low: vulnerabilities.filter(v => v.severity === 'LOW').length,
                unknown: vulnerabilities.filter(v => v.severity === 'UNKNOWN').length,
            },
        };
    }

    /**
     * Calculate overall risk score (0-100)
     */
    function calculateRiskScore(summary, totalComponents) {
        if (totalComponents === 0) return 0;

        const weightedScore =
            (summary.critical * 40) +
            (summary.high * 20) +
            (summary.medium * 8) +
            (summary.low * 2);

        const maxPossible = totalComponents * 40;
        const raw = (weightedScore / maxPossible) * 100;
        return Math.min(100, Math.round(raw));
    }

    function getRiskLevel(score) {
        if (score >= 75) return { label: 'Critical Risk', class: 'risk--critical' };
        if (score >= 50) return { label: 'High Risk', class: 'risk--high' };
        if (score >= 25) return { label: 'Medium Risk', class: 'risk--medium' };
        if (score > 0) return { label: 'Low Risk', class: 'risk--low' };
        return { label: 'No Risk Detected', class: 'risk--none' };
    }

    function sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }

    return {
        batchScan,
        getSeverity,
        getFixVersion,
        getCVEAliases,
        processResults,
        calculateRiskScore,
        getRiskLevel,
        estimateCVSSScore,
    };
})();
