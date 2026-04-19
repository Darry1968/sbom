/**
 * SBOM Generator - SPDX 2.3 & CycloneDX 1.5 Document Generators
 */

const SBOMGenerator = (() => {
    'use strict';

    function generateUUID() {
        return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
            const r = Math.random() * 16 | 0;
            return (c === 'x' ? r : (r & 0x3 | 0x8)).toString(16);
        });
    }

    function sanitizeSPDXId(name) {
        return name.replace(/[^a-zA-Z0-9.-]/g, '-').replace(/^-+|-+$/g, '');
    }

    function nowISO() {
        return new Date().toISOString();
    }

    // Map ecosystem to SPDX package download location prefix
    function getDownloadUrl(component) {
        const { ecosystem, name, version } = component;
        switch (ecosystem) {
            case 'npm': return `https://registry.npmjs.org/${name}/-/${name.split('/').pop()}-${version}.tgz`;
            case 'PyPI': return `https://pypi.org/project/${name}/${version}/`;
            case 'Go': return `https://proxy.golang.org/${name}/@v/${version}.zip`;
            case 'Maven': {
                const parts = name.split(':');
                if (parts.length === 2) {
                    const groupPath = parts[0].replace(/\./g, '/');
                    return `https://repo1.maven.org/maven2/${groupPath}/${parts[1]}/${version}/${parts[1]}-${version}.jar`;
                }
                return 'NOASSERTION';
            }
            case 'crates.io': return `https://crates.io/api/v1/crates/${name}/${version}/download`;
            case 'RubyGems': return `https://rubygems.org/downloads/${name}-${version}.gem`;
            case 'Packagist': return `https://packagist.org/packages/${name}#${version}`;
            case 'NuGet': return `https://www.nuget.org/packages/${name}/${version}`;
            case 'Pub': return `https://pub.dev/packages/${name}/versions/${version}`;
            default: return 'NOASSERTION';
        }
    }

    /**
     * Generate SPDX 2.3 JSON document
     */
    function generateSPDX(projectName, projectVersion, components, vulnerabilities = []) {
        const documentNamespace = `https://spdx.org/spdxdocs/${sanitizeSPDXId(projectName)}-${generateUUID()}`;
        const timestamp = nowISO();

        const spdxPackages = components.map((comp, i) => {
            const spdxId = `SPDXRef-Package-${sanitizeSPDXId(comp.name)}-${i}`;
            const pkg = {
                SPDXID: spdxId,
                name: comp.name,
                versionInfo: comp.version || 'NOASSERTION',
                downloadLocation: getDownloadUrl(comp),
                filesAnalyzed: false,
                supplier: 'NOASSERTION',
                licenseConcluded: comp.license || 'NOASSERTION',
                licenseDeclared: comp.license || 'NOASSERTION',
                copyrightText: 'NOASSERTION',
                externalRefs: [
                    {
                        referenceCategory: 'PACKAGE-MANAGER',
                        referenceType: 'purl',
                        referenceLocator: comp.purl,
                    }
                ],
            };

            // Add security references for known vulns
            const compVulns = vulnerabilities.filter(v =>
                v.affected && v.affected.some(a =>
                    a.package && a.package.name === comp.name && a.package.ecosystem === comp.ecosystem
                )
            );
            for (const vuln of compVulns) {
                for (const alias of (vuln.aliases || [])) {
                    if (alias.startsWith('CVE-')) {
                        pkg.externalRefs.push({
                            referenceCategory: 'SECURITY',
                            referenceType: 'cpe23Type',
                            referenceLocator: alias,
                        });
                    }
                }
            }

            if (comp.hash) {
                const hashAlgo = comp.hash.startsWith('sha512-') ? 'SHA512' :
                                 comp.hash.startsWith('sha256-') ? 'SHA256' :
                                 comp.hash.startsWith('sha1-') ? 'SHA1' : null;
                if (hashAlgo) {
                    pkg.checksums = [{
                        algorithm: hashAlgo,
                        checksumValue: comp.hash.split('-')[1] || comp.hash,
                    }];
                }
            }

            return pkg;
        });

        // Relationships
        const relationships = [
            {
                spdxElementId: 'SPDXRef-DOCUMENT',
                relationshipType: 'DESCRIBES',
                relatedSpdxElement: 'SPDXRef-RootPackage',
            },
        ];

        for (const pkg of spdxPackages) {
            relationships.push({
                spdxElementId: 'SPDXRef-RootPackage',
                relationshipType: 'DEPENDS_ON',
                relatedSpdxElement: pkg.SPDXID,
            });
        }

        return {
            spdxVersion: 'SPDX-2.3',
            dataLicense: 'CC0-1.0',
            SPDXID: 'SPDXRef-DOCUMENT',
            name: projectName,
            documentNamespace,
            creationInfo: {
                created: timestamp,
                creators: [
                    'Tool: SBOM-Generator-Analyzer-1.0.0',
                    'Organization: Open Source Security Tools',
                ],
                licenseListVersion: '3.22',
            },
            packages: [
                {
                    SPDXID: 'SPDXRef-RootPackage',
                    name: projectName,
                    versionInfo: projectVersion,
                    downloadLocation: 'NOASSERTION',
                    filesAnalyzed: false,
                    supplier: 'NOASSERTION',
                    licenseConcluded: 'NOASSERTION',
                    licenseDeclared: 'NOASSERTION',
                    copyrightText: 'NOASSERTION',
                    primaryPackagePurpose: 'APPLICATION',
                },
                ...spdxPackages,
            ],
            relationships,
            documentDescribes: ['SPDXRef-RootPackage'],
        };
    }

    /**
     * Generate CycloneDX 1.5 JSON document
     */
    function generateCycloneDX(projectName, projectVersion, components, vulnerabilities = []) {
        const serialNumber = `urn:uuid:${generateUUID()}`;
        const timestamp = nowISO();

        const cdxComponents = components.map(comp => {
            const cdxComp = {
                type: 'library',
                'bom-ref': comp.purl,
                name: comp.name,
                version: comp.version || '',
                purl: comp.purl,
                scope: comp.scope === 'development' ? 'excluded' : 'required',
            };

            if (comp.license) {
                cdxComp.licenses = [{
                    license: { id: comp.license },
                }];
            }

            if (comp.hash) {
                const hashAlgo = comp.hash.startsWith('sha512-') ? 'SHA-512' :
                                 comp.hash.startsWith('sha256-') ? 'SHA-256' :
                                 comp.hash.startsWith('sha1-') ? 'SHA-1' : null;
                if (hashAlgo) {
                    cdxComp.hashes = [{
                        alg: hashAlgo,
                        content: comp.hash.split('-').slice(1).join('-') || comp.hash,
                    }];
                }
            }

            cdxComp.externalReferences = [{
                type: 'distribution',
                url: getDownloadUrl(comp),
            }];

            return cdxComp;
        });

        // Map vulnerabilities to CycloneDX format
        const cdxVulnerabilities = vulnerabilities.map(vuln => {
            const cdxVuln = {
                id: vuln.id,
                source: {
                    name: 'OSV',
                    url: `https://osv.dev/vulnerability/${vuln.id}`,
                },
                ratings: [],
                description: vuln.summary || vuln.details || '',
                published: vuln.published || '',
                updated: vuln.modified || '',
                affects: [],
            };

            // Aliases (CVE IDs)
            if (vuln.aliases && vuln.aliases.length > 0) {
                cdxVuln.references = vuln.aliases.map(alias => ({
                    id: alias,
                    source: {
                        name: alias.startsWith('CVE-') ? 'NVD' : 'OSV',
                        url: alias.startsWith('CVE-')
                            ? `https://nvd.nist.gov/vuln/detail/${alias}`
                            : `https://osv.dev/vulnerability/${alias}`,
                    },
                }));
            }

            // Severity
            if (vuln.severity && vuln.severity.length > 0) {
                for (const sev of vuln.severity) {
                    const rating = {
                        method: sev.type === 'CVSS_V3' ? 'CVSSv3' : 'CVSSv31',
                        vector: sev.score,
                    };
                    // Extract score from CVSS vector
                    const scoreMatch = sev.score && sev.score.match(/CVSS:[^/]+\/(.+)/);
                    if (scoreMatch) {
                        rating.score = parseCVSSScore(sev.score);
                        rating.severity = cvssToSeverity(rating.score);
                    }
                    cdxVuln.ratings.push(rating);
                }
            }

            // Affected packages
            if (vuln.affected) {
                for (const aff of vuln.affected) {
                    if (aff.package) {
                        const ref = `pkg:${ecosystemToPurlType(aff.package.ecosystem)}/${aff.package.name}`;
                        cdxVuln.affects.push({
                            ref,
                            versions: (aff.ranges || []).map(r => ({
                                range: r.events ? r.events.map(e => Object.values(e)[0]).join(' - ') : '',
                            })),
                        });
                    }
                }
            }

            return cdxVuln;
        });

        const bom = {
            bomFormat: 'CycloneDX',
            specVersion: '1.5',
            serialNumber,
            version: 1,
            metadata: {
                timestamp,
                tools: {
                    components: [{
                        type: 'application',
                        name: 'SBOM-Generator-Analyzer',
                        version: '1.0.0',
                        author: 'Open Source Security Tools',
                    }],
                },
                component: {
                    type: 'application',
                    name: projectName,
                    version: projectVersion,
                    'bom-ref': `pkg:generic/${projectName}@${projectVersion}`,
                },
            },
            components: cdxComponents,
            dependencies: [
                {
                    ref: `pkg:generic/${projectName}@${projectVersion}`,
                    dependsOn: cdxComponents.map(c => c['bom-ref']),
                },
            ],
        };

        if (cdxVulnerabilities.length > 0) {
            bom.vulnerabilities = cdxVulnerabilities;
        }

        return bom;
    }

    // --- Helpers ---
    function ecosystemToPurlType(ecosystem) {
        const map = {
            'npm': 'npm',
            'PyPI': 'pypi',
            'Go': 'golang',
            'Maven': 'maven',
            'crates.io': 'cargo',
            'RubyGems': 'gem',
            'Packagist': 'composer',
            'NuGet': 'nuget',
            'Pub': 'pub',
        };
        return map[ecosystem] || 'generic';
    }

    function parseCVSSScore(vector) {
        // Simplified CVSS v3 score estimation from vector
        if (!vector) return 0;
        const parts = vector.split('/');
        let score = 5.0;
        for (const part of parts) {
            if (part.startsWith('AV:N')) score += 1.0;
            if (part.startsWith('AC:L')) score += 0.5;
            if (part.startsWith('PR:N')) score += 0.5;
            if (part.startsWith('UI:N')) score += 0.5;
            if (part.startsWith('S:C')) score += 0.5;
            if (part.startsWith('C:H')) score += 0.5;
            if (part.startsWith('I:H')) score += 0.5;
            if (part.startsWith('A:H')) score += 0.5;
        }
        return Math.min(10, Math.round(score * 10) / 10);
    }

    function cvssToSeverity(score) {
        if (score >= 9.0) return 'critical';
        if (score >= 7.0) return 'high';
        if (score >= 4.0) return 'medium';
        if (score > 0) return 'low';
        return 'none';
    }

    return {
        generateSPDX,
        generateCycloneDX,
        generateUUID,
        ecosystemToPurlType,
    };
})();
