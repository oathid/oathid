#!/usr/bin/env node
// Gate: each error code has a doc page in docs/errors/ (a gate of release 1).
//
// The script collects the error codes from two sources:
// - the Go source in internal/: each problem code literal, for example
//   Code{"flow_expired", 410, "The flow expired."} (internal/httpx/problem.go)
// - the OpenAPI documents in api/openapi/: the values of each "enum" list of
//   a property with the name "code"
// Then it makes sure that docs/errors/<code>.md exists for each code.
//
// The script fails if it finds no code. Thus a change of the OpenAPI layout
// cannot make the gate pass without a check.

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

const specDir = process.env.OPENAPI_DIR ?? 'api/openapi';
const docsDir = process.env.ERROR_DOCS_DIR ?? 'docs/errors';
const goDir = process.env.GO_SOURCE_DIR ?? 'internal';

function goFiles(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return goFiles(path);
    return name.endsWith('.go') && !name.endsWith('_test.go') ? [path] : [];
  });
}

function codesFromGo(text) {
  return [...text.matchAll(/\bCode\{\s*"([a-z0-9_]+)"\s*,/g)].map((m) => m[1]);
}

function codesFromYaml(text) {
  const codes = new Set();
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^(\s*)code:\s*$/);
    if (!m) continue;
    const indent = m[1].length;
    // Read the block of the "code" property: the lines with more indentation.
    for (let j = i + 1; j < lines.length; j++) {
      const line = lines[j];
      if (line.trim() === '') continue;
      const lineIndent = line.match(/^\s*/)[0].length;
      if (lineIndent <= indent) break;
      const inline = line.match(/^\s*enum:\s*\[(.*)\]\s*$/);
      if (inline) {
        for (const v of inline[1].split(',')) codes.add(v.trim().replace(/^['"]|['"]$/g, ''));
        break;
      }
      if (/^\s*enum:\s*$/.test(line)) {
        for (let k = j + 1; k < lines.length; k++) {
          const item = lines[k].match(/^\s*-\s*['"]?([A-Za-z0-9_.-]+)['"]?\s*(#.*)?$/);
          if (!item) break;
          codes.add(item[1]);
        }
        break;
      }
    }
  }
  return codes;
}

const codes = new Set();
for (const file of goFiles(goDir)) {
  for (const c of codesFromGo(readFileSync(file, 'utf8'))) codes.add(c);
}
for (const file of readdirSync(specDir).filter((f) => /\.ya?ml$/.test(f))) {
  for (const c of codesFromYaml(readFileSync(join(specDir, file), 'utf8'))) codes.add(c);
}

if (codes.size === 0) {
  console.error(`No error codes found in ${goDir} or ${specDir}. The gate cannot pass without codes.`);
  process.exit(1);
}

const missing = [...codes].sort().filter((c) => !existsSync(join(docsDir, `${c}.md`)));
console.log(`${codes.size} error codes found in ${goDir} and ${specDir}.`);
if (missing.length > 0) {
  console.error(`These error codes have no page in ${docsDir}/:`);
  for (const c of missing) console.error(`  - ${c} (expected ${docsDir}/${c}.md)`);
  process.exit(1);
}
console.log(`Each error code has a page in ${docsDir}/.`);
