// Host run of the laboratory codec suite (app/entry/src/main/ets/pages/BepTests.ets) against the
// production core modules. The laboratory app itself needs the emulator, which is reserved for other
// work, so this is how the updated expectations are proved without it.
// usage: node experiments/H013-1B/test_lab_codec.mjs
//        H013_LAB_SOURCE=<dir with BepTests.ets and BepFixtures.ets> node ...   (e.g. the HEAD version)
//        H013_CORE_SOURCE_DIR=<dir with BepCodec.ets and outbound/> node ...
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL, fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = resolve(here, '../..');
const coreDir = process.env.H013_CORE_SOURCE_DIR ? resolve(process.env.H013_CORE_SOURCE_DIR)
  : join(repo, 'app/core/src/main/ets');
const labDir = process.env.H013_LAB_SOURCE ? resolve(process.env.H013_LAB_SOURCE)
  : join(repo, 'app/entry/src/main/ets/pages');
const temp = mkdtempSync(join(tmpdir(), 'h0131b-labcodec-'));

const shimArkts = [
  'export const util = {',
  '  TextEncoder: class { encodeInto(s) { return new globalThis.TextEncoder().encode(s); } },',
  '  TextDecoder: { create(encoding, options) { const d = new globalThis.TextDecoder(encoding, options);',
  '    return { decodeToString(data) { return d.decode(data); } }; } },',
  '};',
  '',
].join('\n');
writeFileSync(join(temp, '__shim_arkts.ts'), shimArkts);
writeFileSync(join(temp, '__shim_basics.ts'), 'export class BusinessError extends Error { code = 0; }\nexport const systemDateTime = { TimeType: { STARTUP: 0, ACTIVE: 1 }, getUptime(t, ns) { const ms = performance.now(); return ns ? Math.round(ms * 1e6) : Math.round(ms); } };\n');   // E-D: MonoTime (D9a clock)

const FILES = {
  BepCodec: join(coreDir, 'BepCodec.ets'),
  CoreLog: join(coreDir, 'CoreLog.ets'),
  Lz4: join(coreDir, 'outbound/Lz4.ets'),
  Wire: join(coreDir, 'outbound/Wire.ets'),
  FrameRules: join(coreDir, 'outbound/FrameRules.ets'),
  Deadline: join(coreDir, 'outbound/Deadline.ets'), MonoTime: join(coreDir, 'outbound/MonoTime.ets'),
  PeerLink: join(coreDir, 'outbound/PeerLink.ets'),
};
const sources = {};
for (const [name, path] of Object.entries(FILES)) sources[name] = readFileSync(path, 'utf8');
function exportsOf(source) {
  const types = new Set();
  for (const m of source.matchAll(/export\s+(interface|type)\s+([A-Za-z0-9_]+)/g)) types.add(m[2]);
  return types;
}
function transform(name, source) {
  let out = source.replace(/import\s*\{([^}]*)\}\s*from\s*'([^']+)';/g, (full, names, spec) => {
    const base = spec === '@kit.ArkTS' ? '__shim_arkts' : spec === '@kit.BasicServicesKit' ? '__shim_basics' : spec.split('/').pop().replace(/\.ts$/, '');
    if (sources[base] === undefined && base !== '__shim_arkts' && base !== '__shim_basics') throw new Error('unresolved import ' + spec + ' in ' + name);
    const types = exportsOf(sources[base] ?? '');
    const list = names.split(',').map((s) => s.trim()).filter(Boolean);
    const t = list.filter((n) => types.has(n));
    const v = list.filter((n) => !types.has(n));
    const parts = [];
    if (t.length) parts.push("import type { " + t.join(', ') + " } from './" + base + ".ts';");
    if (v.length) parts.push("import { " + v.join(', ') + " } from './" + base + ".ts';");
    return parts.join('\n');
  });
  out = out.replace(/from\s*'([^']+)'/g, (full, spec) => {
    const base = spec === '@kit.ArkTS' ? '__shim_arkts' : spec === '@kit.BasicServicesKit' ? '__shim_basics' : spec.split('/').pop().replace(/\.ts$/, '');
    return "from './" + base + ".ts'";
  });
  return out;
}
for (const [name, source] of Object.entries(sources)) writeFileSync(join(temp, name + '.ts'), transform(name, source));

// The public surface the laboratory suite imports from @harmonysync/core, re-pointed at the production modules.
writeFileSync(join(temp, '__core.ts'), [
  "export type { Hello, BepFrame } from './BepCodec.ts';",
  "export { Stream, concat, hex, unhex, helloFrame, frame, closeBody, readClose } from './BepCodec.ts';",
  '',
].join('\n'));

const coreTypes = exportsOf(sources.BepCodec);
function transformLab(source) {
  return source
    .replace(/import\s*\{([^}]*)\}\s*from\s*'@harmonysync\/core';/, (full, names) => {
      const list = names.split(',').map((s) => s.trim()).filter(Boolean);
      const t = list.filter((n) => coreTypes.has(n));
      const v = list.filter((n) => !coreTypes.has(n));
      const parts = [];
      if (t.length) parts.push("import type { " + t.join(', ') + " } from './__core.ts';");
      if (v.length) parts.push("import { " + v.join(', ') + " } from './__core.ts';");
      return parts.join('\n');
    })
    .replace(/from\s*'\.\/BepFixtures'/g, "from './BepFixtures.ts'");
}
writeFileSync(join(temp, 'BepFixtures.ts'), transformLab(readFileSync(join(labDir, 'BepFixtures.ets'), 'utf8')));
writeFileSync(join(temp, 'BepTests.ts'), transformLab(readFileSync(join(labDir, 'BepTests.ets'), 'utf8')));

const lab = await import(pathToFileURL(join(temp, 'BepTests.ts')).href);
let failed = null; let count = 0;
try {
  count = lab.runCodecTests();
} catch (e) {
  failed = e;
}
if (failed !== null) {
  console.log('laboratory codec suite (host, production core): FAILED ' + (failed.message ?? String(failed)));
  process.exit(1);
}
console.log('laboratory codec suite (host, production core): passed=' + count + ' failed=0');
