// Loads production core modules (app/core/src/main/ets/*.ets) for host tests. Only the platform seam is adapted:
// '@kit.ArkTS' resolves to a Node shim, relative imports are followed recursively, type-only names are imported as types.
// Host tests of this kind prove logic, not native behaviour.
import { readFileSync, writeFileSync, mkdtempSync, existsSync } from 'node:fs';
import { join, resolve, dirname, basename } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL, fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
export const coreDir = join(resolve(here, '../..'), 'app/core/src/main/ets');
const SHIM = [
  'export const util = {',
  '  TextEncoder: class { encodeInto(s) { return new globalThis.TextEncoder().encode(s); } },',
  '  TextDecoder: { create(e, o) { const d = new globalThis.TextDecoder(e, o); return { decodeToString(x) { return d.decode(x); } }; } },',
  '};', ''].join('\n');

export async function loadCore(rootRelPaths, extraShims = {}, typeOnly = []) {
  const temp = mkdtempSync(join(tmpdir(), 'h017-host-'));
  writeFileSync(join(temp, '__shim_arkts.ts'), SHIM);
  for (const [name, text] of Object.entries(extraShims)) writeFileSync(join(temp, name + '.ts'), text);
  const sources = new Map();
  const queue = rootRelPaths.map((r) => join(coreDir, r));
  while (queue.length) {
    const path = queue.pop();
    const name = basename(path, '.ets');
    if (sources.has(name) || typeOnly.includes(name)) continue;   // typeOnly modules are never loaded: only their types may be imported
    const text = readFileSync(path, 'utf8');
    sources.set(name, text);
    for (const m of text.matchAll(/from\s*'(\.[^']+)'/g)) {
      const dep = resolve(dirname(path), m[1] + '.ets');
      if (existsSync(dep)) queue.push(dep);
    }
  }
  const typeNames = (src) => new Set([...src.matchAll(/export\s+(?:interface|type)\s+([A-Za-z0-9_]+)/g)].map((m) => m[1]));
  const baseOf = (spec) => (spec.startsWith('@kit.') ? '__shim_' + spec.slice(5).toLowerCase() : spec.split('/').pop());
  for (const [name, text] of sources) {
    let out = text.replace(/import\s*\{([^}]*)\}\s*from\s*'([^']+)';/g, (full, names, spec) => {
      const base = baseOf(spec);
      const types = sources.has(base) ? typeNames(sources.get(base)) : new Set();
      const list = names.split(',').map((s) => s.trim()).filter(Boolean);
      const isType = (n) => typeOnly.includes(base) || types.has(n.split(/\s+as\s+/)[0]);
      const t = list.filter(isType), v = list.filter((n) => !isType(n));
      const file = base.startsWith('__shim_') || extraShims[base] !== undefined ? base : base;
      return [t.length ? `import type { ${t.join(', ')} } from './${file}.ts';` : '', v.length ? `import { ${v.join(', ')} } from './${file}.ts';` : ''].join('\n');
    });
    writeFileSync(join(temp, name + '.ts'), out);
  }
  const M = {};
  for (const name of sources.keys()) M[name] = await import(pathToFileURL(join(temp, name + '.ts')).href);
  return M;
}
