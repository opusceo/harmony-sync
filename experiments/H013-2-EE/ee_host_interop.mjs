// H013.2 E-E0 host launch: the shared lab executor (EeLab.ets, production Responder flattened for Node) over node:tls against a REAL
// Syncthing on 127.0.0.1 (started by run_ee.py host). It stands in for one emulator launch to dry-run the apparatus and the analysis.
// Class of evidence: HOST + real Syncthing binary. NOT native (no ArkTS runtime, no NativeTlsPort, no emulator).
// usage: node ee_host_interop.mjs <rawdir> <plan-file> <sandbox-dir> <journal-file>
//   rawdir holds the same files the probe gets as rawfile: client.pem client.key local.hex folder.txt pin-*.hex port-*.txt
import { readFileSync, appendFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { loadEe, hostPlatform, NodeTlsPort } from './ee_host_env.mjs';

const [rawdir, planFile, sandbox, journalFile] = process.argv.slice(2);
const raw = (n) => readFileSync(join(rawdir, n), 'utf8').trim();
const unhex = (h) => new Uint8Array(Buffer.from(h, 'hex'));
mkdirSync(sandbox, { recursive: true });
const M = await loadEe('ee-host');
const cert = raw('client.pem'); const key = raw('client.key');
const target = (portName, pinName) => ({ port: () => new NodeTlsPort(cert, key), portNo: Number(raw(portName)), pin: unhex(raw(pinName)) });
const targets = { peer: target('port-peer.txt', 'pin-peer.hex'), relay: target('port-relay.txt', 'pin-peer.hex'),
  synthetic: target('port-syn.txt', 'pin-syn.hex') };
let seq = 0;
const journal = { push: (line) => { seq++; const l = 'q=' + seq + ' t=' + Date.now() + ' ' + line; appendFileSync(journalFile, l + '\n'); console.log(l); } };
journal.push('START run=host');
const ex = new M.EeLab.EeExecutor(hostPlatform(M, sandbox, unhex(raw('local.hex')), raw('folder.txt'), targets, journal));
const okRun = await ex.run(M.EeLab.parsePlan(readFileSync(planFile, 'utf8')));
journal.push('DONE run=host ok=' + (okRun ? '1' : '0'));
process.exit(okRun ? 0 : 3);
