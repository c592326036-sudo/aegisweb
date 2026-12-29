import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const srcPath = path.join(root, 'core', 'aegis-engine.mjs');
const src = fs.readFileSync(srcPath, 'utf8');

const header = `/* GENERATED FROM core/aegis-engine.mjs — run \`npm run sync\` after editing core. */\n`;

// 1. Sync ESM copies to demo/ and extension/core/
for (const rel of ['demo/aegis-engine.mjs', 'extension/core/aegis-engine.mjs']) {
  const dest = path.join(root, rel);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, header + src, 'utf8');
}

// 2. Build zero-dep classic global script for MV3 content scripts (attaches globalThis.AegisEngine)
const exportNames = [];
const transformed = src
  .replace(/export\s+const\s+([A-Za-z0-9_]+)\s*=/g, (_, name) => {
    exportNames.push(name);
    return `const ${name} =`;
  })
  .replace(/export\s+(async\s+)?function\s+([A-Za-z0-9_]+)/g, (_, asyncKw, name) => {
    exportNames.push(name);
    return `${asyncKw || ''}function ${name}`;
  });

const globalCode = `${header}(function (root) {
'use strict';
${transformed}
root.AegisEngine = {
  ${exportNames.join(',\n  ')}
};
})(typeof globalThis !== 'undefined' ? globalThis : self);
`;

const globalDest = path.join(root, 'extension', 'core', 'aegis-engine.global.js');
fs.mkdirSync(path.dirname(globalDest), { recursive: true });
fs.writeFileSync(globalDest, globalCode, 'utf8');

// 3. Sync public capability manifest JSON schema into demo/schemas/ so standalone/subpath hosting has zero 404s
const schemaSrc = path.join(root, 'schemas', 'capability-manifest.schema.json');
const schemaDest = path.join(root, 'demo', 'schemas', 'capability-manifest.schema.json');
fs.mkdirSync(path.dirname(schemaDest), { recursive: true });
fs.copyFileSync(schemaSrc, schemaDest);

console.log(`Synced ${exportNames.length} exports from core/aegis-engine.mjs + capability-manifest.schema.json`);
