/**
 * SBOM Generator - Dependency File Parsers
 * Supports: npm, PyPI, Go, Maven, Cargo, RubyGems, Composer, NuGet, Pub
 */

const Parsers = (() => {
    'use strict';

    const ECOSYSTEM_MAP = {
        'package.json': 'npm',
        'package-lock.json': 'npm',
        'yarn.lock': 'npm',
        'requirements.txt': 'PyPI',
        'Pipfile.lock': 'PyPI',
        'setup.cfg': 'PyPI',
        'pyproject.toml': 'PyPI',
        'go.mod': 'Go',
        'go.sum': 'Go',
        'pom.xml': 'Maven',
        'build.gradle': 'Maven',
        'build.gradle.kts': 'Maven',
        'Cargo.toml': 'crates.io',
        'Cargo.lock': 'crates.io',
        'Gemfile': 'RubyGems',
        'Gemfile.lock': 'RubyGems',
        'composer.json': 'Packagist',
        'composer.lock': 'Packagist',
        'pubspec.yaml': 'Pub',
        'pubspec.lock': 'Pub',
        'packages.config': 'NuGet',
    };

    function detectFileType(filename) {
        const name = filename.toLowerCase();
        if (name === 'package-lock.json') return 'package-lock.json';
        if (name === 'package.json') return 'package.json';
        if (name.endsWith('.csproj') || name.endsWith('.vbproj') || name.endsWith('.fsproj')) return 'csproj';
        for (const key of Object.keys(ECOSYSTEM_MAP)) {
            if (name === key.toLowerCase() || name.endsWith(key.toLowerCase())) {
                return key;
            }
        }
        return null;
    }

    function getEcosystem(filename) {
        const type = detectFileType(filename);
        if (!type) return 'Unknown';
        if (type === 'csproj') return 'NuGet';
        return ECOSYSTEM_MAP[type] || 'Unknown';
    }

    // --- npm: package.json ---
    function parsePackageJson(content, filename) {
        const pkg = JSON.parse(content);
        const components = [];

        const addDeps = (deps, scope) => {
            if (!deps) return;
            for (const [name, version] of Object.entries(deps)) {
                components.push({
                    name,
                    version: cleanVersion(version),
                    ecosystem: 'npm',
                    scope,
                    source: filename,
                    purl: `pkg:npm/${encodeURIComponent(name)}@${cleanVersion(version)}`,
                    license: '',
                    hash: '',
                });
            }
        };

        addDeps(pkg.dependencies, 'runtime');
        addDeps(pkg.devDependencies, 'development');
        addDeps(pkg.peerDependencies, 'runtime');
        addDeps(pkg.optionalDependencies, 'runtime');

        return {
            projectName: pkg.name || 'unknown',
            projectVersion: pkg.version || '0.0.0',
            components,
        };
    }

    // --- npm: package-lock.json ---
    function parsePackageLock(content, filename) {
        const lock = JSON.parse(content);
        const components = [];

        // v2/v3 format (packages)
        if (lock.packages) {
            for (const [path, info] of Object.entries(lock.packages)) {
                if (path === '') continue; // root project
                const name = path.replace(/^node_modules\//, '').replace(/^.*node_modules\//, '');
                if (!name || !info.version) continue;
                components.push({
                    name,
                    version: info.version,
                    ecosystem: 'npm',
                    scope: info.dev ? 'development' : 'runtime',
                    source: filename,
                    purl: `pkg:npm/${encodeURIComponent(name)}@${info.version}`,
                    license: '',
                    hash: info.integrity || '',
                });
            }
        }
        // v1 format (dependencies)
        else if (lock.dependencies) {
            const walk = (deps, dev = false) => {
                for (const [name, info] of Object.entries(deps)) {
                    components.push({
                        name,
                        version: info.version,
                        ecosystem: 'npm',
                        scope: (info.dev || dev) ? 'development' : 'runtime',
                        source: filename,
                        purl: `pkg:npm/${encodeURIComponent(name)}@${info.version}`,
                        license: '',
                        hash: info.integrity || '',
                    });
                    if (info.dependencies) {
                        walk(info.dependencies, info.dev || dev);
                    }
                }
            };
            walk(lock.dependencies);
        }

        return {
            projectName: lock.name || 'unknown',
            projectVersion: lock.version || '0.0.0',
            components: deduplicateComponents(components),
        };
    }

    // --- Python: requirements.txt ---
    function parseRequirementsTxt(content, filename) {
        const components = [];
        const lines = content.split('\n');

        for (let line of lines) {
            line = line.trim();
            // Skip comments, empty lines, flags, URLs
            if (!line || line.startsWith('#') || line.startsWith('-') || line.startsWith('http')) continue;

            // Remove inline comments
            const commentIdx = line.indexOf('#');
            if (commentIdx > 0) line = line.substring(0, commentIdx).trim();

            // Remove extras like requests[security]
            line = line.replace(/\[.*?\]/, '');

            // Remove environment markers (;)
            const markerIdx = line.indexOf(';');
            if (markerIdx > 0) line = line.substring(0, markerIdx).trim();

            // Parse name and version
            const match = line.match(/^([a-zA-Z0-9_.-]+)\s*(?:([><=!~]+)\s*([a-zA-Z0-9._*-]+))?/);
            if (match) {
                const name = match[1];
                const version = match[3] || '*';
                components.push({
                    name: name.toLowerCase(),
                    version,
                    ecosystem: 'PyPI',
                    scope: 'runtime',
                    source: filename,
                    purl: `pkg:pypi/${name.toLowerCase()}@${version}`,
                    license: '',
                    hash: '',
                });
            }
        }

        return {
            projectName: 'python-project',
            projectVersion: '0.0.0',
            components,
        };
    }

    // --- Python: Pipfile.lock ---
    function parsePipfileLock(content, filename) {
        const lock = JSON.parse(content);
        const components = [];

        const processDeps = (deps, scope) => {
            if (!deps) return;
            for (const [name, info] of Object.entries(deps)) {
                const version = (info.version || '').replace(/^==/, '');
                components.push({
                    name: name.toLowerCase(),
                    version: version || '*',
                    ecosystem: 'PyPI',
                    scope,
                    source: filename,
                    purl: `pkg:pypi/${name.toLowerCase()}@${version}`,
                    license: '',
                    hash: info.hashes ? info.hashes[0] : '',
                });
            }
        };

        processDeps(lock.default, 'runtime');
        processDeps(lock.develop, 'development');

        return {
            projectName: 'python-project',
            projectVersion: '0.0.0',
            components,
        };
    }

    // --- Go: go.mod ---
    function parseGoMod(content, filename) {
        const components = [];
        const lines = content.split('\n');
        let inRequire = false;
        let moduleName = 'go-project';

        for (let line of lines) {
            line = line.trim();

            // Module name
            const modMatch = line.match(/^module\s+(.+)/);
            if (modMatch) {
                moduleName = modMatch[1].trim();
                continue;
            }

            // Require block
            if (line === 'require (') {
                inRequire = true;
                continue;
            }
            if (line === ')') {
                inRequire = false;
                continue;
            }

            // Single-line require
            const singleMatch = line.match(/^require\s+(\S+)\s+(\S+)/);
            if (singleMatch) {
                addGoComponent(components, singleMatch[1], singleMatch[2], filename, line);
                continue;
            }

            // Multi-line require block entries
            if (inRequire) {
                const depMatch = line.match(/^(\S+)\s+(\S+)/);
                if (depMatch) {
                    addGoComponent(components, depMatch[1], depMatch[2], filename, line);
                }
            }
        }

        return {
            projectName: moduleName,
            projectVersion: '0.0.0',
            components,
        };
    }

    function addGoComponent(components, path, version, filename, line) {
        const isIndirect = line.includes('// indirect');
        components.push({
            name: path,
            version: version.replace(/\/go\.mod$/, ''),
            ecosystem: 'Go',
            scope: isIndirect ? 'development' : 'runtime',
            source: filename,
            purl: `pkg:golang/${path}@${version}`,
            license: '',
            hash: '',
        });
    }

    // --- Maven: pom.xml ---
    function parsePomXml(content, filename) {
        const components = [];
        const parser = new DOMParser();
        const doc = parser.parseFromString(content, 'text/xml');

        const parseError = doc.querySelector('parsererror');
        if (parseError) {
            throw new Error('Invalid XML in pom.xml');
        }

        // Resolve properties
        const properties = {};
        const propNodes = doc.querySelectorAll('project > properties > *');
        propNodes.forEach(node => {
            properties[node.tagName] = node.textContent;
        });

        const resolveVersion = (v) => {
            if (!v) return '*';
            const match = v.match(/^\$\{(.+)\}$/);
            if (match) return properties[match[1]] || v;
            return v;
        };

        const deps = doc.querySelectorAll('dependency');
        deps.forEach(dep => {
            const groupId = dep.querySelector('groupId')?.textContent || '';
            const artifactId = dep.querySelector('artifactId')?.textContent || '';
            const version = resolveVersion(dep.querySelector('version')?.textContent || '*');
            const scope = dep.querySelector('scope')?.textContent || 'compile';

            if (groupId && artifactId) {
                components.push({
                    name: `${groupId}:${artifactId}`,
                    version,
                    ecosystem: 'Maven',
                    scope: ['test', 'provided'].includes(scope) ? 'development' : 'runtime',
                    source: filename,
                    purl: `pkg:maven/${groupId}/${artifactId}@${version}`,
                    license: '',
                    hash: '',
                });
            }
        });

        const projectName = doc.querySelector('project > artifactId')?.textContent || 'maven-project';
        const projectVersion = doc.querySelector('project > version')?.textContent || '0.0.0';

        return {
            projectName,
            projectVersion: resolveVersion(projectVersion),
            components,
        };
    }

    // --- Rust: Cargo.toml ---
    function parseCargoToml(content, filename) {
        const components = [];
        const lines = content.split('\n');
        let section = '';

        for (let line of lines) {
            line = line.trim();
            if (!line || line.startsWith('#')) continue;

            // Section header
            const sectionMatch = line.match(/^\[(.+)\]$/);
            if (sectionMatch) {
                section = sectionMatch[1];
                continue;
            }

            if (section === 'dependencies' || section === 'dev-dependencies' || section === 'build-dependencies') {
                const scope = section === 'dependencies' ? 'runtime' : 'development';

                // Simple: name = "version"
                const simpleMatch = line.match(/^([a-zA-Z0-9_-]+)\s*=\s*"([^"]+)"/);
                if (simpleMatch) {
                    components.push({
                        name: simpleMatch[1],
                        version: cleanVersion(simpleMatch[2]),
                        ecosystem: 'crates.io',
                        scope,
                        source: filename,
                        purl: `pkg:cargo/${simpleMatch[1]}@${cleanVersion(simpleMatch[2])}`,
                        license: '',
                        hash: '',
                    });
                    continue;
                }

                // Complex: name = { version = "...", ... }
                const complexMatch = line.match(/^([a-zA-Z0-9_-]+)\s*=\s*\{.*version\s*=\s*"([^"]+)"/);
                if (complexMatch) {
                    components.push({
                        name: complexMatch[1],
                        version: cleanVersion(complexMatch[2]),
                        ecosystem: 'crates.io',
                        scope,
                        source: filename,
                        purl: `pkg:cargo/${complexMatch[1]}@${cleanVersion(complexMatch[2])}`,
                        license: '',
                        hash: '',
                    });
                }
            }
        }

        // Extract project name
        let projectName = 'rust-project';
        const nameMatch = content.match(/\[package\][\s\S]*?name\s*=\s*"([^"]+)"/);
        if (nameMatch) projectName = nameMatch[1];

        let projectVersion = '0.0.0';
        const verMatch = content.match(/\[package\][\s\S]*?version\s*=\s*"([^"]+)"/);
        if (verMatch) projectVersion = verMatch[1];

        return { projectName, projectVersion, components };
    }

    // --- Ruby: Gemfile.lock ---
    function parseGemfileLock(content, filename) {
        const components = [];
        const lines = content.split('\n');
        let inSpecs = false;

        for (let line of lines) {
            if (line.trim() === 'specs:') {
                inSpecs = true;
                continue;
            }

            // New section
            if (line.match(/^[A-Z]/) || line.trim() === '') {
                if (line.trim() !== '' && !line.trim().startsWith('remote:') && !line.trim().startsWith('specs:')) {
                    inSpecs = false;
                }
                continue;
            }

            if (inSpecs) {
                // Top-level gem (4 spaces indent)
                const gemMatch = line.match(/^ {4}([a-zA-Z0-9_.-]+)\s+\(([^)]+)\)/);
                if (gemMatch) {
                    components.push({
                        name: gemMatch[1],
                        version: gemMatch[2],
                        ecosystem: 'RubyGems',
                        scope: 'runtime',
                        source: filename,
                        purl: `pkg:gem/${gemMatch[1]}@${gemMatch[2]}`,
                        license: '',
                        hash: '',
                    });
                }
            }
        }

        return {
            projectName: 'ruby-project',
            projectVersion: '0.0.0',
            components,
        };
    }

    // --- PHP: composer.json ---
    function parseComposerJson(content, filename) {
        const pkg = JSON.parse(content);
        const components = [];

        const addDeps = (deps, scope) => {
            if (!deps) return;
            for (const [name, version] of Object.entries(deps)) {
                // Skip PHP and extensions
                if (name === 'php' || name.startsWith('ext-')) continue;
                components.push({
                    name,
                    version: cleanVersion(version),
                    ecosystem: 'Packagist',
                    scope,
                    source: filename,
                    purl: `pkg:composer/${name}@${cleanVersion(version)}`,
                    license: '',
                    hash: '',
                });
            }
        };

        addDeps(pkg.require, 'runtime');
        addDeps(pkg['require-dev'], 'development');

        return {
            projectName: pkg.name || 'php-project',
            projectVersion: pkg.version || '0.0.0',
            components,
        };
    }

    // --- PHP: composer.lock ---
    function parseComposerLock(content, filename) {
        const lock = JSON.parse(content);
        const components = [];

        const processPkgs = (pkgs, scope) => {
            if (!pkgs) return;
            for (const pkg of pkgs) {
                components.push({
                    name: pkg.name,
                    version: (pkg.version || '').replace(/^v/, ''),
                    ecosystem: 'Packagist',
                    scope,
                    source: filename,
                    purl: `pkg:composer/${pkg.name}@${(pkg.version || '').replace(/^v/, '')}`,
                    license: pkg.license ? pkg.license.join(', ') : '',
                    hash: '',
                });
            }
        };

        processPkgs(lock.packages, 'runtime');
        processPkgs(lock['packages-dev'], 'development');

        return {
            projectName: 'php-project',
            projectVersion: '0.0.0',
            components,
        };
    }

    // --- Dart: pubspec.yaml ---
    function parsePubspecYaml(content, filename) {
        const components = [];
        const lines = content.split('\n');
        let section = '';
        let indent = 0;

        for (let line of lines) {
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith('#')) continue;

            // Detect section
            if (line.match(/^dependencies:/) || line.match(/^dev_dependencies:/)) {
                section = line.includes('dev_') ? 'development' : 'runtime';
                indent = 0;
                continue;
            }

            // New top-level section
            if (!line.startsWith(' ') && !line.startsWith('\t')) {
                section = '';
                continue;
            }

            if (section) {
                // Simple: name: ^version
                const simpleMatch = trimmed.match(/^([a-zA-Z0-9_]+):\s*[\^~]?([0-9][0-9.]*)/);
                if (simpleMatch) {
                    components.push({
                        name: simpleMatch[1],
                        version: simpleMatch[2],
                        ecosystem: 'Pub',
                        scope: section,
                        source: filename,
                        purl: `pkg:pub/${simpleMatch[1]}@${simpleMatch[2]}`,
                        license: '',
                        hash: '',
                    });
                }
            }
        }

        // Extract project name
        let projectName = 'dart-project';
        const nameMatch = content.match(/^name:\s*(.+)/m);
        if (nameMatch) projectName = nameMatch[1].trim();

        return { projectName, projectVersion: '0.0.0', components };
    }

    // --- .NET: *.csproj ---
    function parseCsproj(content, filename) {
        const components = [];
        const parser = new DOMParser();
        const doc = parser.parseFromString(content, 'text/xml');

        const refs = doc.querySelectorAll('PackageReference');
        refs.forEach(ref => {
            const name = ref.getAttribute('Include') || ref.getAttribute('include') || '';
            const version = ref.getAttribute('Version') || ref.getAttribute('version') || '*';
            if (name) {
                components.push({
                    name,
                    version,
                    ecosystem: 'NuGet',
                    scope: 'runtime',
                    source: filename,
                    purl: `pkg:nuget/${name}@${version}`,
                    license: '',
                    hash: '',
                });
            }
        });

        return {
            projectName: 'dotnet-project',
            projectVersion: '0.0.0',
            components,
        };
    }

    // --- NuGet: packages.config ---
    function parsePackagesConfig(content, filename) {
        const components = [];
        const parser = new DOMParser();
        const doc = parser.parseFromString(content, 'text/xml');

        const pkgs = doc.querySelectorAll('package');
        pkgs.forEach(pkg => {
            const name = pkg.getAttribute('id') || '';
            const version = pkg.getAttribute('version') || '*';
            if (name) {
                components.push({
                    name,
                    version,
                    ecosystem: 'NuGet',
                    scope: 'runtime',
                    source: filename,
                    purl: `pkg:nuget/${name}@${version}`,
                    license: '',
                    hash: '',
                });
            }
        });

        return {
            projectName: 'dotnet-project',
            projectVersion: '0.0.0',
            components,
        };
    }

    // --- Python: setup.cfg ---
    function parseSetupCfg(content, filename) {
        const components = [];
        const lines = content.split('\n');
        let inInstallRequires = false;

        for (let line of lines) {
            const trimmed = line.trim();

            if (trimmed === 'install_requires =') {
                inInstallRequires = true;
                continue;
            }

            if (inInstallRequires) {
                if (!line.startsWith(' ') && !line.startsWith('\t') && trimmed !== '') {
                    inInstallRequires = false;
                    continue;
                }
                if (!trimmed) continue;

                const match = trimmed.match(/^([a-zA-Z0-9_.-]+)\s*(?:([><=!~]+)\s*([a-zA-Z0-9._*-]+))?/);
                if (match) {
                    components.push({
                        name: match[1].toLowerCase(),
                        version: match[3] || '*',
                        ecosystem: 'PyPI',
                        scope: 'runtime',
                        source: filename,
                        purl: `pkg:pypi/${match[1].toLowerCase()}@${match[3] || '*'}`,
                        license: '',
                        hash: '',
                    });
                }
            }
        }

        return {
            projectName: 'python-project',
            projectVersion: '0.0.0',
            components,
        };
    }

    // --- Helpers ---
    function cleanVersion(v) {
        if (!v) return '*';
        return v.replace(/^[\^~>=<! ]+/, '').trim();
    }

    function deduplicateComponents(components) {
        const seen = new Map();
        for (const comp of components) {
            const key = `${comp.ecosystem}:${comp.name}@${comp.version}`;
            if (!seen.has(key)) {
                seen.set(key, comp);
            }
        }
        return Array.from(seen.values());
    }

    // --- Main Parser Router ---
    function parse(filename, content) {
        const type = detectFileType(filename);
        if (!type) {
            throw new Error(`Unsupported file format: ${filename}`);
        }

        switch (type) {
            case 'package.json': return parsePackageJson(content, filename);
            case 'package-lock.json': return parsePackageLock(content, filename);
            case 'requirements.txt': return parseRequirementsTxt(content, filename);
            case 'Pipfile.lock': return parsePipfileLock(content, filename);
            case 'setup.cfg': return parseSetupCfg(content, filename);
            case 'go.mod': return parseGoMod(content, filename);
            case 'go.sum': return parseGoMod(content, filename); // similar format
            case 'pom.xml': return parsePomXml(content, filename);
            case 'Cargo.toml': return parseCargoToml(content, filename);
            case 'Gemfile.lock': return parseGemfileLock(content, filename);
            case 'composer.json': return parseComposerJson(content, filename);
            case 'composer.lock': return parseComposerLock(content, filename);
            case 'pubspec.yaml': return parsePubspecYaml(content, filename);
            case 'packages.config': return parsePackagesConfig(content, filename);
            case 'csproj': return parseCsproj(content, filename);
            default:
                throw new Error(`Parser not implemented for: ${type}`);
        }
    }

    return {
        parse,
        detectFileType,
        getEcosystem,
        deduplicateComponents,
        ECOSYSTEM_MAP,
    };
})();
