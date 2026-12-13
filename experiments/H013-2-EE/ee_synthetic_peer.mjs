// H013.2 E-E5: the SYNTHETIC BEP peer of the host (NOT Syncthing). A TLS 1.3 server that runs the scripted model peer of ee_host_env.mjs
// (ScriptedPeer) behind a real socket: it learns the client's device ID from the client certificate, answers Hello and ClusterConfig,
// and after our Index sends the scripted request sequence (default: a valid control request, then offset+1, wrong hash, foreign name,
// other folder, 2 MiB). Every session is logged as one JSON line. Syncthing itself never sends such requests, so E-E5 "unauthorized"
// is a synthetic-peer result and is reported as such.
// usage: node ee_synthetic_peer.mjs <port> <cert.pem> <key.pem> <folder> <log.jsonl> [script=bad-requests|download] [kinds=a,b,..]
//        [kinds2=a,b,..]  (request kinds of the SECOND connection, e.g. the size limit in its own session)
import { readFileSync, appendFileSync } from 'node:fs';
import tls from 'node:tls';
import { createHash } from 'node:crypto';
import { loadEe, ScriptedPeer } from './ee_host_env.mjs';

const [portS, certF, keyF, folder, logF, ...rest] = process.argv.slice(2);
const opt = Object.fromEntries(rest.map((a) => a.split('=')));
const M = await loadEe('ee-syn');
const certPem = readFileSync(certF, 'utf8');
const derOf = (pem) => Buffer.from(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64');
const OWN_DER = new Uint8Array(derOf(certPem));
const OWN_ID = new Uint8Array(createHash('sha256').update(OWN_DER).digest());
const log = (o) => appendFileSync(logF, JSON.stringify({ t: Date.now(), ...o }) + '\n');

let conns = 0;
const server = tls.createServer({ cert: certPem, key: readFileSync(keyF, 'utf8'), requestCert: true, rejectUnauthorized: false,
  minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' }, (sock) => {
  const raw = sock.getPeerCertificate(true).raw;
  if (!raw) { log({ ev: 'no_client_cert' }); sock.destroy(); return; }
  const client = new Uint8Array(createHash('sha256').update(raw).digest());
  const peer = new ScriptedPeer(M, { der: OWN_DER, pin: OWN_ID, local: client, folder,
    peerCluster: M.BepCodec.clusterBody(OWN_ID, client, folder, 'Synthetic', 'Phone', 'ee-lab') });
  conns++;
  const myConn = conns;
  const so = { script: opt.script ?? 'bad-requests' };
  const kinds = myConn >= 2 && opt.kinds2 ? opt.kinds2 : opt.kinds;
  if (kinds) so.kinds = kinds.split(',');
  const seam = peer.port(so);
  const s = peer.sessions[0];
  seam.setHandlers((bytes) => { if (!sock.destroyed) sock.write(Buffer.from(bytes)); }, () => { }, () => { sock.end(); });
  sock.on('data', (d) => { seam.send(new Uint8Array(d)).catch(() => { }); });
  const fin = (why) => { log({ ev: 'session_end', conn: myConn, why, client: Buffer.from(client).toString('hex'), clusters: s.clusters.length,
    indexes: s.indexes.length, responses: s.responses.map((r) => ({ id: r.id, code: r.code, len: r.data.length })), badResults: s.badResults,
    requested: s.requested, verified: s.verified, bad: s.bad, closesSeen: s.closesSeen, scriptError: s.scriptError ?? null }); };
  let ended = false;
  sock.on('close', () => { if (!ended) { ended = true; fin('close'); } });
  sock.on('error', () => { if (!ended) { ended = true; fin('error'); } });
  log({ ev: 'accepted', conn: myConn, client: Buffer.from(client).toString('hex'), script: so.script, kinds: so.kinds ?? null });
});
server.listen(Number(portS), '127.0.0.1', () => log({ ev: 'listening', port: Number(portS) }));
process.on('SIGTERM', () => { server.close(); process.exit(0); });
