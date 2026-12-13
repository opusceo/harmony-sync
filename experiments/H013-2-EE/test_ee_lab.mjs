// H013.2 E-E0 host checks: the shared lab executor EeLab.ets with the REAL core sources (Responder, PinnedTlsTransport, PeerLink,
// SendCatalog over node:sqlite, VerifiedStaging, ...) against a STATEFUL scripted Syncthing-like peer at the TlsPort seam.
// Covers the E-E plan steps before any emulator run: E-E1 (1 and 3 blocks), E-E2 (128 KiB..1 MiB), E-E3 (ED-M05: reconnect, new
// generation, same content), E-E4A (interrupted socket, reconnect in the same process after a safe release), E-E4B (a new process:
// recovery runs, the old generation is not served), E-E5 (R13 source change, staging corruption, quarantine, unauthorized requests).
// NOT native behaviour and NOT interoperability with Syncthing (that is E-E1..E-E5 on the emulator).
// usage: node experiments/H013-2-EE/test_ee_lab.mjs
import { mkdtempSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { loadEe, hostPlatform, ScriptedPeer, sha, hexOf, repo } from './ee_host_env.mjs';

let passed = 0; const failures = [];
function ok(c, l) { if (c) passed++; else { failures.push(l); console.log('FAIL ' + l); } }
async function check(name, fn) { try { await fn(); } catch (e) { failures.push(name + ' threw: ' + ((e && e.stack) || e)); console.log('FAIL ' + name + ' threw: ' + e); } }
process.on('unhandledRejection', (e) => { failures.push('unhandled rejection: ' + e); });

const M = await loadEe('ee');
const L = M.EeLab;
const { clusterBody } = M.BepCodec;
const { decodeIndex } = M.IndexCodec;
const { indexIdOf, responderClusterBody } = M.Responder;

const FOLDER = 'x5';
const DER = new Uint8Array(Buffer.from('fake-der-of-the-pinned-syncthing-peer'));
const PIN = sha(DER);
const LOCAL = new Uint8Array(32); LOCAL.set([0xF3, 0x12, 0xA9, 0x77, 0x01, 0xFE, 0x80, 0x5C]); LOCAL.fill(0x42, 8);   // high bit set: > 2^63
const LOCAL_SHORT = BigInt('0xF312A97701FE805C').toString();

function pySha(pairs) {
  const out = execFileSync('python3', ['-I', join(repo, 'experiments/H013-2-EE/ee_synth.py'), ...pairs.flat().map(String)], { encoding: 'utf8' });
  return out.trim().split('\n');
}
const lines = (j, kind) => j.filter((l) => l.startsWith(kind + ' '));
function kv(line) { const o = {}; for (const t of line.split(' ').slice(1)) { const i = t.indexOf('='); if (i > 0) o[t.slice(0, i)] = t.slice(i + 1); } return o; }

let envN = 0;
function newDir() { const d = mkdtempSync(join(tmpdir(), 'h013-ee-env-' + (++envN) + '-')); return d; }
function newPeer(mod = M) {
  return new ScriptedPeer(mod, { der: DER, pin: PIN, local: LOCAL, folder: FOLDER,
    peerCluster: mod.BepCodec.clusterBody(PIN, LOCAL, FOLDER, 'Peer', 'Phone', 'Lab') });
}
async function runPlan(text, peer, opts = [], mod = M, dir = newDir()) {
  const journal = [];
  const targets = { peer: { port: () => peer.port(opts.shift() ?? {}), pin: PIN } };
  const ex = new mod.EeLab.EeExecutor(hostPlatform(mod, dir, LOCAL, FOLDER, targets, journal));
  const okRun = await ex.run(mod.EeLab.parsePlan(text));
  return { ok: okRun, journal, ex, dir };
}

// ---------------------------------------------------------------------------------------------------------- units
await check('short-id', async () => {
  ok(L.shortIdOf(LOCAL) === LOCAL_SHORT, 'short/high-bit short ID exact as uint64 decimal (' + L.shortIdOf(LOCAL) + ')');
  ok(Number(LOCAL_SHORT) > Number.MAX_SAFE_INTEGER, 'short/the vector is beyond a JavaScript Number (precision matters)');
  let all = true;
  for (let i = 0; i < 200; i++) {
    const d = new Uint8Array(randomBytes(32));
    if (L.shortIdOf(d) !== BigInt('0x' + hexOf(d.subarray(0, 8))).toString()) all = false;
  }
  ok(all, 'short/200 random device IDs: decimal of the first 8 bytes (big-endian) equals BigInt');
  const max = new Uint8Array(32).fill(0xFF);
  ok(L.shortIdOf(max) === '18446744073709551615', 'short/the maximum uint64');
  ok(L.shortIdOf(new Uint8Array(32)) === '0', 'short/zero');
  let threw = 0; for (const n of [0, 31, 33]) { try { L.shortIdOf(new Uint8Array(n)); } catch (e) { threw++; } }
  ok(threw === 3, 'short/a device ID that is not 32 bytes is refused');
});

await check('ledger', async () => {
  const v = new L.VersionLedger(LOCAL);
  v.beginEpoch('1');
  const a1 = v.versionOf('a', '10:1'); const b1 = v.versionOf('b', '20:2');
  ok(a1 === '[{"id":"' + LOCAL_SHORT + '","value":"1"}]', 'ledger/a new file gets the epoch, counter id = our short ID (' + a1 + ')');
  v.beginEpoch('2');
  const a2 = v.versionOf('a', '10:9'); const b2 = v.versionOf('b', '20:2');
  ok(JSON.parse(a2)[0].value === '2' && BigInt(JSON.parse(a2)[0].value) > BigInt(JSON.parse(a1)[0].value), 'ledger/a changed file gets a strictly higher version');
  ok(b2 === b1, 'ledger/an unchanged file keeps its version byte for byte');
  let threw = 0;
  for (const e of ['2', '1', '-1', 'x', '18446744073709551616']) { try { v.beginEpoch(e); } catch (x) { threw++; } }
  ok(threw === 5, 'ledger/an epoch that does not increase or is not a uint64 is refused');
  v.beginEpoch('18446744073709551615');
  ok(JSON.parse(v.versionOf('a', 'new'))[0].value === '18446744073709551615', 'ledger/the uint64 maximum epoch stays exact');
});

await check('synth', async () => {
  const cases = [[1, 0], [1, 1], [7, 131071], [2, 300001], [99, 1048576 + 3]];
  const py = pySha(cases);
  const js = cases.map(([s, n]) => hexOf(sha(L.synthChunk(s, 0, n))));
  ok(py.join() === js.join(), 'synth/the host Python implementation (ee_synth.py) gives the same SHA-256 as EeLab for 5 sizes');
  const whole = L.synthChunk(5, 0, 600000);
  const parts = Buffer.concat([L.synthChunk(5, 0, 262144), L.synthChunk(5, 262144, 262144), L.synthChunk(5, 524288, 75712)]);
  ok(Buffer.compare(Buffer.from(whole), parts) === 0, 'synth/content is addressable by position (chunked writes give the same bytes)');
  ok(hexOf(sha(L.synthChunk(1, 0, 4096))) !== hexOf(sha(L.synthChunk(2, 0, 4096))), 'synth/another seed gives another content');
  const b = L.synthChunk(3, 0, 262144);
  ok(Buffer.compare(Buffer.from(b.subarray(0, 131072)), Buffer.from(b.subarray(131072))) !== 0, 'synth/no period of one block');
});

await check('plan', async () => {
  const s = L.parsePlan('# c\ngen g1 epoch=1 bs=262144 a.bin:10:1 b.bin:0:2\nserve g1 idle=9000 hook=corrupt-staging:a.bin\npause g1 ms=5\nafter-restart g1 epoch=1\n');
  ok(s.length === 4 && s[0].files.length === 2 && s[0].blockSize === 262144 && s[1].hook === 'corrupt-staging' && s[1].hookName === 'a.bin' &&
    s[1].idleMs === 9000 && s[1].target === 'peer', 'plan/steps parsed');
  ok(L.generationIdOf('g1', 3) === 'ee-g1-e3', 'plan/generation id');
  let threw = 0;
  for (const bad of ['gen g1 epoch=1 bs=65536 a:1:1', 'gen g1 epoch=0 bs=131072 a:1:1', 'serve g1 target=elsewhere', 'serve g1 hook=delete:a',
    'serve g1 color=red', 'gen g1 epoch=1 bs=131072', 'jump g1', 'gen G1 epoch=1 bs=131072 a:1:1', 'gen g1 epoch=1 bs=131072 a:-1:1']) {
    try { L.parsePlan(bad); } catch (e) { threw++; }
  }
  ok(threw === 9, 'plan/9 malformed lines refused (' + threw + ')');
});

// ---------------------------------------------------------------------------------------------------------- E-E1
await check('ee1', async () => {
  const peer = newPeer();
  const r = await runPlan('gen g1 epoch=1 bs=131072 one.bin:100000:11 three.bin:300001:12\nserve g1\n', peer);
  const g = kv(lines(r.journal, 'GEN')[0]); const s = kv(lines(r.journal, 'SESSION')[0]);
  ok(r.ok && s.outcome === 'served' && s.code === 'PEER_CLOSED' && s.released === '1', 'ee1/the session is served and released (' + s.outcome + '/' + s.code + ')');
  const [h1, h3] = pySha([[11, 100000], [12, 300001]]);
  ok(peer.assembled('one.bin') && hexOf(sha(peer.assembled('one.bin'))) === h1, 'ee1/1-block file: the assembled peer copy equals the host-computed SHA-256');
  ok(peer.assembled('three.bin') && hexOf(sha(peer.assembled('three.bin'))) === h3, 'ee1/3-block file: the assembled peer copy equals the host-computed SHA-256');
  ok(g.files.includes('one.bin:100000:1:' + h1) && g.files.includes('three.bin:300001:3:' + h3), 'ee1/the journal names sizes, block counts and the same SHA-256');
  ok(peer.sessions[0].requested === 4 && peer.sessions[0].verified === 4 && peer.sessions[0].bad === 0, 'ee1/4 blocks requested and verified');
  ok(g.indexId === indexIdOf(g.manifest) && r.ex.manifestOf('g1').manifestId === g.manifest, 'ee1/the journalled index identity is that of the manifest');
  const ix = decodeIndex(Buffer.from(peer.sessions[0].indexes[0], 'hex'), FOLDER);
  ok(ix.files.every((f) => f.version.length === 1 && f.version[0].id === LOCAL_SHORT && f.version[0].value === '1'), 'ee1/each Index entry carries {our short ID: epoch 1}');
  ok(ix.files.map((f) => f.sequence).join() === '1,2', 'ee1/sequences 1..N');
  ok(peer.sessions[0].clusters[0] === hexOf(responderClusterBody(LOCAL, PIN, FOLDER, 'ee-lab', 'harmony-sync-ee', 'syncthing', g.indexId, '2')),
    'ee1/our ClusterConfig: send_only, two devices, index identity and max sequence of the generation');
});

// ---------------------------------------------------------------------------------------------------------- E-E2
await check('ee2', async () => {
  for (const B of [131072, 262144, 524288, 1048576]) {
    const peer = newPeer(); const size = 3 * B + 777;
    const r = await runPlan('gen g' + B + ' epoch=1 bs=' + B + ' f.bin:' + size + ':' + (B % 97) + '\nserve g' + B + '\n', peer);
    const s = kv(lines(r.journal, 'SESSION')[0]);
    const ix = decodeIndex(Buffer.from(peer.sessions[0].indexes[0], 'hex'), FOLDER);
    const [h] = pySha([[B % 97, size]]);
    ok(s.outcome === 'served' && ix.files[0].blockSize === B && ix.files[0].blocks.length === 4 &&
      ix.files[0].blocks.slice(0, 3).every((b) => b.size === B) && ix.files[0].blocks[3].size === 777,
      'ee2/' + (B / 1024) + ' KiB: one block size per generation, 3 full blocks + 777 B (' + s.outcome + ')');
    ok(peer.assembled('f.bin') && hexOf(sha(peer.assembled('f.bin'))) === h && peer.sessions[0].responses.every((x) => x.data.length <= B),
      'ee2/' + (B / 1024) + ' KiB: assembled SHA-256 = host, no Response above the block size');
  }
});

// ---------------------------------------------------------------------------------------------------------- E-E3 (ED-M05)
await check('ee3', async () => {
  const peer = newPeer();
  const plan = ['gen g1 epoch=1 bs=131072 a.bin:300000:21 b.bin:200000:22', 'serve g1', 'serve g1',
    'gen g2 epoch=2 bs=131072 a.bin:300000:31 b.bin:200000:22', 'serve g2',
    'gen g3 epoch=3 bs=131072 a.bin:300000:31 b.bin:200000:22', 'serve g3'].join('\n');
  const r = await runPlan(plan, peer);
  const S = peer.sessions; const gens = lines(r.journal, 'GEN').map(kv); const ses = lines(r.journal, 'SESSION').map(kv);
  ok(r.ok && ses.length === 4 && ses.every((x) => x.outcome === 'served' && x.released === '1'), 'ee3/four sessions served and released');
  ok(S[0].clusters[0] === S[1].clusters[0] && S[0].indexes[0] === S[1].indexes[0], 'ee3/reconnect of the same generation: the same ClusterConfig (index identity) and byte-identical Index');
  ok(S[1].requested === 0 && ses[1].served === '0', 'ee3/reconnect: the (model) peer needs nothing, nothing is served');
  ok(new Set(gens.map((g) => g.indexId)).size === 3, 'ee3/every new generation has a new index identity (' + gens.map((g) => g.indexId).join(',') + ')');
  const ver = (sess, name) => decodeIndex(Buffer.from(S[sess].indexes[0], 'hex'), FOLDER).files.find((f) => f.name === name).version;
  ok(ver(2, 'a.bin')[0].value === '2' && ver(0, 'a.bin')[0].value === '1', 'ee3/the changed file a.bin: version 1 -> 2 (higher)');
  ok(JSON.stringify(ver(2, 'b.bin')) === JSON.stringify(ver(0, 'b.bin')), 'ee3/the unchanged file b.bin keeps its version in the new generation');
  ok(JSON.stringify(ver(3, 'a.bin')) === JSON.stringify(ver(2, 'a.bin')) && JSON.stringify(ver(3, 'b.bin')) === JSON.stringify(ver(0, 'b.bin')),
    'ee3/same content as a new generation (g3): a new identity, every version unchanged');
  ok(S[2].requested === 3 && S[3].requested === 0, 'ee3/the model peer fetched only the changed file (3 blocks), nothing for g3');
  const seqs = S.map((x) => decodeIndex(Buffer.from(x.indexes[0], 'hex'), FOLDER).files.map((f) => f.sequence).join());
  ok(seqs.every((q) => q === '1,2'), 'ee3/sequences restart at 1 in every generation (' + seqs.join('|') + ')');
  const [ha, hb] = pySha([[31, 300000], [22, 200000]]);
  ok(hexOf(sha(peer.assembled('a.bin'))) === ha && hexOf(sha(peer.assembled('b.bin'))) === hb, 'ee3/final peer copies equal the host SHA-256 of g2/g3');
});

// ---------------------------------------------------------------------------------------------------------- E-E4A
await check('ee4a', async () => {
  const peer = newPeer();
  const size = 40 * 131072 - 5;
  const r = await runPlan('gen g1 epoch=1 bs=131072 big.bin:' + size + ':41\nserve g1\nserve g1\n', peer, [{ stopAfterResponses: 7 }, {}]);
  const ses = lines(r.journal, 'SESSION').map(kv);
  ok(peer.sessions[0].interrupted && ses[0].outcome !== 'served' && ses[0].served === '7', 'ee4a/the socket closes after 7 blocks: not served (' + ses[0].outcome + '/' + ses[0].code + ')');
  ok(ses[0].released === '1' && ses[0].restart === '0' && ses[0].pendingNative === '0', 'ee4a/ownership was released safely (no pending native write)');
  ok(ses.length === 2 && ses[1].outcome === 'served' && ses[1].served === '33', 'ee4a/a new connection in the same process serves the remaining 33 blocks');
  const [h] = pySha([[41, size]]);
  ok(hexOf(sha(peer.assembled('big.bin'))) === h, 'ee4a/the peer copy is complete and equals the host SHA-256');
  ok(peer.sessions[0].clusters[0] === peer.sessions[1].clusters[0], 'ee4a/the same index identity after the interruption');
});

// ---------------------------------------------------------------------------------------------------------- E-E4B (a new process)
await check('ee4b', async () => {
  const peer = newPeer(); const dir = newDir();
  const first = await runPlan('gen g1 epoch=1 bs=131072 big.bin:2000000:51\nserve g1\n', peer, [{ stopAfterResponses: 3 }], M, dir);
  ok(lines(first.journal, 'SESSION').length === 1, 'ee4b/precondition: an interrupted session in the first process');
  const oldDesc = first.ex.descriptorsOf('g1')[0];
  // a new process: fresh module copies (own static state), the same sandbox and catalog file
  const M2 = await loadEe('ee-restart');
  let connects = 0;
  const peer2 = newPeer(M2); const realPort = peer2.port.bind(peer2); peer2.port = (o) => { connects++; return realPort(o); };
  const second = await runPlan('after-restart g1 epoch=1\n', peer2, [], M2, dir);
  const rec = kv(lines(second.journal, 'RECOVER')[0] ?? 'RECOVER');
  ok(second.ok && rec.before === 'closed', 'ee4b/the new process finds the generation closed in the catalog (' + rec.before + ')');
  ok(lines(second.journal, 'RESTART_POLICY')[0]?.includes('action=refused reason=NO_PERSISTED_SOURCE_IDENTITY network=untouched'),
    'ee4b/the old generation is not served after the restart (no persisted source identity)');
  ok(connects === 0, 'ee4b/the network is not touched');
  ok(rec.uncertain === '0', 'ee4b/recovery reports nothing uncertain (' + rec.uncertain + ')');
  // OBSERVATION (finding for the mentor, not a pass condition): a rescan in the new process yields the same identity
  const auth = new M2.SandboxAuthorization.SandboxAuthorization([dir]);
  const again = (await new M2.SourceScanner.SourceScanner(auth).scan([{ itemKey: oldDesc.itemKey, name: oldDesc.name, kind: 'file',
    sourceUri: oldDesc.sourceUri, grant: oldDesc.grant, versionJson: oldDesc.versionJson, sequence: oldDesc.sequence }], 131072))[0];
  const same = JSON.stringify(again.identity) === JSON.stringify(oldDesc.identity);
  console.log('OBSERVATION ee4b: a rescan after the restart gives ' + (same ? 'the SAME' : 'a different') +
    ' source identity (ino/size/mtimeS); before P1 the refusal rested on the caller only, since P1 the core refuses it too (ee4b-core)');
});

// P1.1: E-E4B without the lab caller's guard. The first process keeps the generation (keep=1); the second hands it to the Responder.
await check('ee4b-core', async () => {
  const peer = newPeer(); const dir = newDir();
  const first = await runPlan('gen g1 epoch=1 bs=131072 big.bin:2000000:51 keep=1\nserve g1\n', peer, [{ stopAfterResponses: 3 }], M, dir);
  ok(lines(first.journal, 'KEPT_WRITE').length === 1, 'ee4b-core/the first process kept the generation');
  const g1 = kv(lines(first.journal, 'GEN')[0]);
  const M3 = await loadEe('ee-restart-core');
  const peer3 = newPeer(M3);
  const second = await runPlan('after-restart g1 epoch=1 policy=none\nserve-kept g1 epoch=1\ngen g2 epoch=2 bs=131072 small.bin:300000:52\nserve g2\n',
    peer3, [{}], M3, dir);
  ok(lines(second.journal, 'RESTART_POLICY')[0]?.includes('action=none lab_guard=off'), 'ee4b-core/no guard in the lab caller');
  const kept = kv(lines(second.journal, 'KEPT_LOAD')[0] ?? 'KEPT_LOAD');
  ok(kept.manifest === g1.manifest && kept.gid === g1.gid, 'ee4b-core/the Responder is handed exactly the published generation (' + kept.manifest + ')');
  const ses = lines(second.journal, 'SESSION').map(kv); const wr = lines(second.journal, 'WRITES').map(kv);
  ok(ses.length === 2 && ses[0].label === 'g1' && ses[0].outcome === 'refused' && ses[0].code === 'BUDGET_GENERATION_STALE',
    'ee4b-core/the old generation is refused by the core (' + (ses[0] && ses[0].outcome) + '/' + (ses[0] && ses[0].code) + ')');
  ok(ses[0].indexSent === '0' && ses[0].served === '0' && ses[0].released === '1', 'ee4b-core/no Index, no data, ownership released');
  ok(wr[0].label === 'g1' && wr[0].connects === '0' && wr[0].writes === '0', 'ee4b-core/no connection and no write for the old generation');
  ok(ses[1].label === 'g2' && ses[1].outcome === 'served' && Number(ses[1].served) > 0, 'ee4b-core/a generation of the new process is served (' + (ses[1] && ses[1].outcome) + ')');
  const b1 = kv(lines(first.journal, 'BOOT')[0]); const b2 = kv(lines(second.journal, 'BOOT')[0]);
  ok(b1.valid === '1' && b2.valid === '1' && b1.prefix !== b2.prefix, 'ee4b-core/one valid boot id per process, different across processes');
  const fsb = kv(lines(second.journal, 'FSB')[0] ?? 'FSB');
  ok(fsb.overdue === '0' && fsb.timeouts === '0', 'ee4b-core/no FsBoundary timeout in the new process');
});

// ---------------------------------------------------------------------------------------------------------- E-E5
await check('ee5-source-change', async () => {
  const peer = newPeer();
  const r = await runPlan('gen g1 epoch=1 bs=131072 a.bin:300000:61 b.bin:5000:62\nserve g1 hook=change-source:a.bin\n', peer, [{ pipeline: true }]);
  const s = kv(lines(r.journal, 'SESSION')[0]);
  ok(s.hook === 'source_appended' && s.indexSent === '1', 'ee5/r13: the source changed after the Index, before the first Request');
  ok(Number(s.hookHeld) >= 2, 'ee5/r13: the later pipelined Requests were held back too, none reached the Responder before the change (held ' + s.hookHeld + ')');
  ok(s.outcome === 'refused' && s.code === 'GENERATION_INVALID' && s.genInvalid === '1', 'ee5/r13: GENERATION_INVALID (' + s.outcome + '/' + s.code + ')');
  ok(s.stagingMarked === '0' && s.restart === '0' && s.released === '1', 'ee5/r13: class "generation refused": no staging mark, no quarantine');
  ok(peer.sessions[0].responses.filter((x) => x.code === 0).length === 0 && !peer.assembled('a.bin'), 'ee5/r13: no data left, the peer has no copy');
});

await check('ee5-staging', async () => {
  const peer = newPeer();
  const r = await runPlan('gen g1 epoch=1 bs=131072 one.bin:300000:71\nserve g1 hook=corrupt-staging:one.bin\n', peer, [{ pipeline: true }]);
  const s = kv(lines(r.journal, 'SESSION')[0]);
  ok(s.hook === 'staging_byte_flipped', 'ee5/staging: one byte of the staged copy flipped after the Index');
  ok(Number(s.hookHeld) >= 2, 'ee5/staging: the later pipelined Requests were held back too (held ' + s.hookHeld + ')');
  ok(s.outcome === 'refused' && s.code === 'GENERATION_INVALID' && s.stagingMarked === '1', 'ee5/staging: class "staging invalidated" (' + s.code + ', marked ' + s.stagingMarked + ')');
  ok(s.restart === '0' && s.released === '1', 'ee5/staging: a proven mismatch is not a quarantine');
  ok(peer.sessions[0].responses.filter((x) => x.code === 0).length === 0, 'ee5/staging: no Response with data (the corrupted block never leaves)');
});

await check('ee5-unauthorized', async () => {
  const peer = newPeer();
  const r = await runPlan('gen g1 epoch=1 bs=131072 a.bin:300000:81\nserve g1\nserve g1\n', peer,
    [{ script: 'bad-requests', kinds: ['offset+1', 'wrong-hash', 'foreign-name', 'other-folder', 'size-2MiB'] },
     { script: 'bad-requests', kinds: ['size-2MiB'] }]);
  await peer.sessions[0].done; await peer.sessions[1].done;
  const ses = lines(r.journal, 'SESSION').map(kv); const br = peer.sessions[0].badResults; const br2 = peer.sessions[1].badResults;
  ok(br[0].kind === 'control' && br[0].ok && br2[0].ok, 'ee5/unauthorized: the control request of the synthetic script is served correctly');
  ok(br.slice(1, 4).map((x) => x.kind).join() === 'offset+1,wrong-hash,foreign-name' && br.slice(1, 4).every((x) => x.code !== 0 && x.len === 0),
    'ee5/unauthorized: offset+1, wrong hash, foreign name -> error Response without data (' + JSON.stringify(br.slice(1, 4)) + ')');
  ok(br[4] && br[4].kind === 'other-folder' && br[4].code === 'no-response' && ses[0].invalid === '4' && ses[0].errResp === '3',
    'ee5/unauthorized: the 4th invalid request (other folder) ends the session without any Response (' + JSON.stringify(br[4]) + ')');
  ok(ses[0].outcome === 'refused' && ses[0].code === 'INVALID_REQUESTS' && ses[0].restart === '0' && ses[0].served === '1',
    'ee5/unauthorized: refused INVALID_REQUESTS, only the control block served (' + ses[0].code + ')');
  ok(br2[1].kind === 'size-2MiB' && (br2[1].code === 'no-response' || (br2[1].code !== 0 && br2[1].len === 0)) && ses[1].outcome !== 'served' &&
    ses[1].served === '1', 'ee5/unauthorized: a 2 MiB request gets no data and ends the session (' + ses[1].outcome + '/' + ses[1].code + ', ' + JSON.stringify(br2[1]) + ')');
});

await check('ee5-quarantine', async () => {
  // class "uncertain native state": host-only injection (an uncertain close of the staging read); the plan must stop there
  const MQ = await loadEe('ee-quarantine');
  const peer = newPeer(MQ); const io = MQ.__corefile.io;
  const realPort = peer.port.bind(peer);
  peer.port = (o) => { const p = realPort(o); const send = p.send; let n = 0; p.send = (b) => { if (++n === 3) io.failClose = true; return send(b); }; return p; };
  const r = await runPlan('gen g1 epoch=1 bs=131072 a.bin:300000:91\nserve g1\nserve g1\n', peer, [], MQ);
  io.failClose = false;
  const ses = lines(r.journal, 'SESSION').map(kv);
  ok(ses.length === 1 && ses[0].outcome === 'uncertain' && ses[0].restart === '1' && ses[0].released === '0', 'ee5/quarantine: uncertain, restart required, not released (' + JSON.stringify(ses[0]) + ')');
  ok(lines(r.journal, 'QUARANTINE').length === 1 && !r.ok, 'ee5/quarantine: the plan stops, the second serve never runs (fail-closed)');
  ok(lines(r.journal, 'STEP_FAILED').length === 0 && lines(r.journal, 'SERVE_START').length === 1,
    'ee5/quarantine: the stop is the quarantine decision itself, not a failing next step (no reopen is attempted)');
  ok(peer.sessions.length === 1, 'ee5/quarantine: no reconnect after an uncertain state');
});

// ---------------------------------------------------------------------------------------------------------- E-E5 over a real TLS socket
// The same synthetic peer process the emulator run uses (ee_synthetic_peer.mjs), reached by the Node Responder through node:tls.
await check('ee5-synthetic-tls', async () => {
  const { spawn } = await import('node:child_process');
  const { readFileSync, existsSync } = await import('node:fs');
  const { NodeTlsPort } = await import('./ee_host_env.mjs');
  const d = newDir();
  const mk = (n, cn) => {
    execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', join(d, n + '.key')]);
    execFileSync('openssl', ['req', '-new', '-x509', '-key', join(d, n + '.key'), '-days', '2', '-subj', '/CN=' + cn, '-addext',
      'basicConstraints=critical,CA:FALSE', '-out', join(d, n + '.pem')], { stdio: 'ignore' });
  };
  mk('srv', 'syncthing'); mk('cli', 'syncthing');
  const der = (f) => Buffer.from(readFileSync(f, 'utf8').replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64');
  const srvPin = sha(der(join(d, 'srv.pem'))); const cliId = sha(der(join(d, 'cli.pem')));
  const logF = join(d, 'syn.jsonl'); const port = 23000 + Math.floor(Math.random() * 500);
  const child = spawn(process.execPath, [join(repo, 'experiments/H013-2-EE/ee_synthetic_peer.mjs'), String(port), join(d, 'srv.pem'),
    join(d, 'srv.key'), FOLDER, logF], { stdio: 'ignore' });
  try {
    for (let i = 0; i < 100 && !(existsSync(logF) && readFileSync(logF, 'utf8').includes('listening')); i++) await new Promise((r) => setTimeout(r, 100));
    const journal = [];
    const targets = { synthetic: { port: () => new NodeTlsPort(readFileSync(join(d, 'cli.pem'), 'utf8'), readFileSync(join(d, 'cli.key'), 'utf8')),
      pin: srvPin, portNo: port }, peer: { pin: srvPin } };
    const ex = new L.EeExecutor(hostPlatform(M, newDir(), cliId, FOLDER, targets, journal));
    await ex.run(L.parsePlan('gen g1 epoch=1 bs=131072 a.bin:300000:81\nserve g1 target=synthetic\n'));
    for (let i = 0; i < 50 && !readFileSync(logF, 'utf8').includes('session_end'); i++) await new Promise((r) => setTimeout(r, 100));
    const s = kv(lines(journal, 'SESSION')[0] ?? 'SESSION');
    const end = readFileSync(logF, 'utf8').trim().split('\n').map((l) => JSON.parse(l)).find((o) => o.ev === 'session_end');
    ok(s.outcome === 'refused' && s.code === 'INVALID_REQUESTS' && s.served === '1', 'ee5-tls/over a real TLS socket: refused INVALID_REQUESTS, only the control block served (' + s.outcome + '/' + s.code + ')');
    ok(end && end.client === hexOf(cliId) && end.badResults[0].ok && end.badResults.slice(1, 4).every((x) => x.code !== 0 && x.len === 0),
      'ee5-tls/the synthetic peer saw our device ID, a correct control block and three error Responses without data');
  } finally { child.kill('SIGTERM'); }
});

console.log('H013.2 E-E0 lab executor (host): passed=' + passed + ' failed=' + failures.length);
if (failures.length) { for (const f of failures) console.log('  ' + f); process.exit(1); }
