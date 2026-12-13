#!/usr/bin/env node
// License scan of the Go and npm dependencies against .github/license-policy.json.
//
// Usage:
//   node .github/scripts/license-scan.mjs npm <project-folder>...
//   node .github/scripts/license-scan.mjs go <go-licenses-report.csv> [<go-modules.txt>]
//
// npm: each project folder must have node_modules (run "pnpm install" first).
// The script reads "pnpm licenses list --json".
// go: the CSV comes from "go-licenses report ./...": package,url,license.
// The optional modules file comes from "go list -m -f '{{.Path}} {{.Version}}' all".
// It gives the version of each module. Without it, the script reads the
// version from the license URL.
//
// An exception with a "version" applies only to that exact version. Thus a
// newer version of the same module fails the scan.
//
// The scan fails if a dependency has a license that is not in "allowed" and
// has no matching exception. An SPDX expression with OR passes if one choice
// passes. An expression with AND passes if all parts pass.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const policy = JSON.parse(readFileSync(fileURLToPath(new URL('../license-policy.json', import.meta.url)), 'utf8'));
const allowed = new Set(policy.allowed);

function samePackage(ecosystem, exceptionPackage, pkg) {
  // A Go exception names a module. It covers the packages of that module.
  if (ecosystem === 'go') return pkg === exceptionPackage || pkg.startsWith(`${exceptionPackage}/`);
  return pkg === exceptionPackage;
}

function isException(ecosystem, project, pkg, version, license) {
  return policy.exceptions.some(
    (e) =>
      e.ecosystem === ecosystem &&
      (e.project === project || e.project === '*') &&
      samePackage(ecosystem, e.package, pkg) &&
      e.license === license &&
      (e.version === undefined || version.split(',').every((v) => v === e.version)),
  );
}

// Evaluates an SPDX expression. Precedence: AND binds before OR.
function passes(expression, check) {
  const expr = expression.trim().replace(/^\((.*)\)$/s, '$1');
  const orParts = expr.split(/\s+OR\s+/i);
  if (orParts.length > 1) return orParts.some((p) => passes(p, check));
  const andParts = expr.split(/\s+AND\s+/i);
  if (andParts.length > 1) return andParts.every((p) => passes(p, check));
  return check(expr.replace(/[()]/g, '').trim());
}

const failures = [];

function evaluate(ecosystem, project, pkg, versions, license) {
  const ok = passes(license || 'UNKNOWN', (id) => allowed.has(id) || isException(ecosystem, project, pkg, versions, id));
  if (!ok) failures.push(`${ecosystem} ${project}: ${pkg}@${versions} has the license "${license || 'UNKNOWN'}"`);
}

function scanNpm(project) {
  if (!existsSync(`${project}/node_modules`)) {
    failures.push(`npm ${project}: no node_modules. Run "pnpm -C ${project} install" before the scan.`);
    return;
  }
  const out = execFileSync('pnpm', ['-C', project, 'licenses', 'list', '--json'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  const byLicense = JSON.parse(out);
  let count = 0;
  for (const [license, pkgs] of Object.entries(byLicense)) {
    for (const p of pkgs) {
      count++;
      evaluate('npm', project, p.name, (p.versions ?? []).join(','), license);
    }
  }
  console.log(`npm ${project}: ${count} packages scanned`);
}

function goModules(file) {
  if (!file) return [];
  return readFileSync(file, 'utf8')
    .split('\n')
    .map((l) => l.trim().split(/\s+/))
    .filter((p) => p.length >= 2 && p[1])
    .map(([path, version]) => ({ path, version }))
    .sort((a, b) => b.path.length - a.path.length);
}

function goVersion(modules, pkg, url) {
  const mod = modules.find((m) => pkg === m.path || pkg.startsWith(`${m.path}/`));
  if (mod) return mod.version;
  // Examples: .../blob/v0.3.1/LICENSE and .../+/v0.57.0:LICENSE
  const m = (url ?? '').match(/\/blob\/(?:[^/]+\/)?(v[^/]+)\/|\/\+\/(v[^:]+):/);
  return m ? (m[1] ?? m[2]) : '';
}

function scanGo(csvFile, modulesFile) {
  const modules = goModules(modulesFile);
  const lines = readFileSync(csvFile, 'utf8').split('\n').filter(Boolean);
  for (const line of lines) {
    const [pkg, url, license] = line.split(',');
    evaluate('go', '.', pkg, goVersion(modules, pkg, url), license);
  }
  console.log(`go: ${lines.length} packages scanned`);
}

const [ecosystem, ...args] = process.argv.slice(2);
if (ecosystem === 'npm') args.forEach(scanNpm);
else if (ecosystem === 'go') scanGo(args[0], args[1]);
else {
  console.error('Usage: license-scan.mjs npm <folder>... | go <report.csv> [<modules.txt>]');
  process.exit(2);
}

if (failures.length > 0) {
  console.error(`\n${failures.length} dependencies have a license that the policy does not allow:`);
  for (const f of failures) console.error(`  - ${f}`);
  console.error('\nRemove the dependency, or add an exception with a cause to .github/license-policy.json.');
  process.exit(1);
}
console.log('License scan: all dependencies pass.');
