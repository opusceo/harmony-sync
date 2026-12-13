#!/usr/bin/env python3
"""H013.1b live runs E1/E2 (production core, default peer configuration) and E3 (positive control for the T02 measurement).

Two launches of the lab bundle org.harmonysync.h017lab on the emulator against one real Syncthing (1.27.2 or 2.1.2) in its default
configuration for our device (no compression attribute). The production SyncSession is used unchanged for E1/E2 ("normal"). For E3
("overlay") the same page runs against a TEMPORARY copy of app/core in which one line sends an empty Index after ClusterConfig; the overlay
exists only in the scratch project, never in app/. The same event collector, peer, folder and probe judge both variants; the expectation
for RemoteIndexUpdated is the only difference (normal: none; overlay: at least one), and the collector must prove it works in BOTH runs
(DeviceConnected and ClusterConfigReceived for our device were seen), so "no event" cannot mean "nothing was collected".

usage: python3 experiments/H013-1B/live/run_e1.py prepare|build|run <1.27.2|2.1.2> <normal|overlay|encrypted|peerlink|ping|ea>
variant "peerlink" = E4: PeerLink on a real TLS socket (two scenarios against the peer, two against host TLS servers started here).
variant "encrypted" = E5: the peer's folder is receive-encrypted (host-measured behaviour: the peer ends the relation before ClusterConfig).
env:   H017_SCRATCH = scratch directory that holds h017lab.p7b (the signing profile; never in the repository)
"""
import fcntl, hashlib, json, os, re, shutil, signal, socket, ssl, struct, subprocess, sys, threading, time, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / 'experiments/H017-1'))
import run_x5 as X  # noqa: E402
import run_x7 as X7  # noqa: E402

BUNDLE, hd = X.BUNDLE, X.hd
TAG = 'H0131bE1'
FILES = {'x5-file.dat': None, 'e1-multi.bin': None}
PORT_BH, PORT_ST = 22961, 22962
PORT_RC, PORT_DEAD, PORT_TH = 22966, 22967, 22968   # E-B.1: also a TCP peer that never speaks TLS   # E-B: recorder server (counts bytes we send), a port nothing listens on
PORT_HC, PORT_HD, PORT_SC = 22963, 22964, 22965   # E-A: Close-first, drop, stall-then-close
OVERLAY_ANCHOR = "this.state='index';CoreLog.info('H0111B_STAGE index');"
OVERLAY_LINE = "await this.send(1,encodeIndex({folder:c.folder,files:[]}));"   # T02 positive control only; absent from app/


def proj(ver, variant):
    return X.work(ver) / ('proj-e1-' + variant)


def multi_bytes():
    out, i = b'', 0
    while len(out) < 300000:
        out += hashlib.sha256(b'H013-1B-E1-%d' % i).digest(); i += 1
    return out[:300000]


def prepare(ver, variant):
    X.prepare(ver)
    W = X.work(ver)
    (W / 'stA/folder/e1-multi.bin').write_bytes(multi_bytes())
    if variant == 'encrypted':                                  # same edit as live/run_host_live.py: type and folder-level password
        import xml.etree.ElementTree as ET
        cfgp = W / 'stA/config.xml'
        root = ET.parse(cfgp).getroot()
        folder = root.find('folder')
        folder.set('type', 'receiveencrypted')
        ET.SubElement(folder, 'encryptionPassword').text = 'h0131b-lab-only'
        ET.indent(root); ET.ElementTree(root).write(cfgp, encoding='utf-8', xml_declaration=True)
    p = proj(ver, variant)
    shutil.copytree(W / 'proj', p, symlinks=True, ignore=shutil.ignore_patterns('build', '.hvigor', 'oh_modules'))
    shutil.rmtree(p / 'core')
    shutil.copytree(REPO / 'app/core', p / 'core', symlinks=True, ignore=shutil.ignore_patterns('build', '.hvigor', 'oh_modules'))
    if variant == 'overlay':
        f = p / 'core/src/main/ets/SyncSession.ets'
        t = f.read_text()
        assert t.count(OVERLAY_ANCHOR) == 1, 'overlay anchor not unique'
        f.write_text(t.replace(OVERLAY_ANCHOR, OVERLAY_ANCHOR + OVERLAY_LINE))
    pages = p / 'entry/src/main/ets/pages'
    shutil.rmtree(pages); pages.mkdir()
    page = {'encrypted': 'E5Probe', 'peerlink': 'E4Probe', 'ping': 'E4Probe', 'ea': 'E4Probe', 'eb': 'E6Probe'}.get(variant, 'E1Probe')
    shutil.copy(HERE / (page + '.ets'), pages / (page + '.ets'))
    (pages / 'Index.ets').write_text("import { %s } from './%s';\n@Entry\n@Component\nstruct Index {\n  build() { Column() { %s() }.width('100%%').height('100%%') }\n}\n" % (page, page, page))
    rf = p / 'entry/src/main/resources/rawfile'
    shutil.rmtree(rf, ignore_errors=True)
    (rf / 'h0131b').mkdir(parents=True)
    meta = json.loads((W / 'meta.json').read_text())
    (rf / 'h0131b/idA.txt').write_text(meta['server_A_device_id'])
    (rf / 'h0131b/portA.txt').write_text(str(X.PORTS['A'][0]))
    (rf / 'h0131b/mode.txt').write_text(variant if variant in ('ping', 'ea', 'eb') else 'all')
    if variant in ('peerlink', 'ping', 'ea', 'eb'):
        key, crt = W / 'srv.key', W / 'srv.pem'
        X.sh(['openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', str(key)], check=True)
        X.sh(['openssl', 'req', '-new', '-x509', '-key', str(key), '-days', '30', '-subj', '/CN=syncthing', '-addext', 'subjectAltName=DNS:syncthing',
              '-addext', 'basicConstraints=critical,CA:FALSE', '-out', str(crt)], check=True)
        shutil.copy(crt, rf / 'h0131b/srv.pem')
        (rf / 'h0131b/srv.sha256').write_text(X.sha_der(crt))
        (rf / 'h0131b/portBH.txt').write_text(str(PORT_BH)); (rf / 'h0131b/portST.txt').write_text(str(PORT_ST))
        (rf / 'h0131b/portRC.txt').write_text(str(PORT_RC)); (rf / 'h0131b/portDEAD.txt').write_text(str(PORT_DEAD)); (rf / 'h0131b/portTH.txt').write_text(str(PORT_TH))
        for nm, pt in (('HC', PORT_HC), ('HD', PORT_HD), ('SC', PORT_SC)): (rf / ('h0131b/port%s.txt' % nm)).write_text(str(pt))
    print('prepared', p)


def build(ver, variant):
    p = proj(ver, variant)
    env = dict(os.environ, DEVECO_SDK_HOME=str(X.SDK / 'sdk'), JAVA_HOME=os.environ.get('JAVA_HOME', '/usr/lib/jvm/java-21-openjdk-amd64'),
               PATH=':'.join([str(X.SDK / 'tool/node/bin'), str(X.SDK / 'bin'), os.environ['PATH']]))
    subprocess.run(['ohpm', 'install', '--all'], cwd=p, env=env, capture_output=True, text=True, timeout=300, check=True)
    r = subprocess.run(['hvigorw', 'assembleHap', '--mode', 'module', '-p', 'product=default', '-p', 'buildMode=debug', '--no-daemon'],
                       cwd=p, env=env, capture_output=True, text=True, timeout=900)
    (X.work(ver) / ('build-e1-%s.log' % variant)).write_text(r.stdout[-6000:] + r.stderr[-3000:])
    assert r.returncode == 0 and 'BUILD SUCCESSFUL' in r.stdout, 'build failed'
    print('BUILD SUCCESSFUL', variant)


class Events(threading.Thread):
    """Collects every Syncthing event of peer A for the whole run (events API, long poll)."""
    def __init__(self):
        super().__init__(daemon=True); self.events, self.stop, self.errors = [], False, 0
    def run(self):
        since = 0
        while not self.stop:
            try:
                req = urllib.request.Request(X7.API['A'] + '/rest/events?since=%d&timeout=2' % since, headers={'X-API-Key': X7.KEY})
                with urllib.request.urlopen(req, timeout=10) as r:
                    for e in json.loads(r.read() or b'[]'):
                        since = max(since, e['id']); self.events.append(e)
            except Exception:
                self.errors += 1; time.sleep(0.5)


def who(e):
    d = e.get('data')
    if not isinstance(d, dict):          # some event types carry a string or a list
        return ''
    return d.get('device') or d.get('id') or ''


def bep_hello():
    def f(n, v): return bytes([n << 3 | 2, len(v)]) + v
    body = f(1, b'host-lab') + f(2, b'syncthing') + f(3, b'v0.0.0-lab')
    return struct.pack('>IH', 0x2EA7D90B, len(body)) + body


class LabServer(threading.Thread):
    """TLS 1.3 server for E4. mode 'silent': completes TLS and never answers. mode 'stall': sends a valid Hello, then does not read for
    stall_s seconds (the client's writes cannot settle), then drains."""
    def __init__(self, W, port, mode, stall_s=14):
        super().__init__(daemon=True)
        self.mode, self.stall_s, self.log = mode, stall_s, []
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(str(W / 'srv.pem'), str(W / 'srv.key'))
        self.ctx = ctx
        self.ls = socket.socket(); self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self.ls.bind(('127.0.0.1', port)); self.ls.listen(4); self.ls.settimeout(1)
        self.stop = False
    def run(self):
        while not self.stop:
            try:
                raw, _ = self.ls.accept()
            except OSError:
                continue
            if self.mode == 'tcphang':                  # E-B.1: accept the TCP connection, never start TLS, hold it
                self.log.append('tcp_accepted'); time.sleep(8); raw.close(); continue
            try:
                c = self.ctx.wrap_socket(raw, server_side=True)
                self.log.append('tls_ok %s' % c.version())
                t0 = time.time()
                if self.mode == 'stall':
                    c.sendall(bep_hello())
                    time.sleep(self.stall_s)
                    self.log.append('drain_start after %.1fs' % (time.time() - t0))
                    c.settimeout(2); got = 0
                    try:
                        while time.time() - t0 < self.stall_s + 30:
                            d = c.recv(65536)
                            if not d: break
                            got += len(d)
                    except (socket.timeout, OSError):
                        pass
                    self.log.append('drained_bytes %d' % got)
                elif self.mode == 'record':              # E-B: sends a Hello at once (bait), then counts every byte the client sends for 4 s
                    c.sendall(bep_hello()); c.settimeout(1); got = 0; t1 = time.time()
                    while time.time() - t1 < 4:
                        try:
                            d = c.recv(65536)
                            if not d: break
                            got += len(d)
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                    self.log.append('rx_bytes %d' % got)
                elif self.mode == 'closefirst':          # E-A EA-A: Hello, then a BEP Close (type 7, reason) before any ClusterConfig, then the socket
                    c.sendall(bep_hello()); time.sleep(0.5)
                    reason = b'lab: closing before ClusterConfig'
                    body = b'\x0a' + bytes([len(reason)]) + reason
                    c.sendall(struct.pack('>H', 2) + b'\x08\x07' + struct.pack('>I', len(body)) + body)
                    time.sleep(1)
                elif self.mode == 'drop':                # E-A EA-B: Hello, 3 s of silence, then the connection is dropped without a BEP Close
                    c.sendall(bep_hello()); time.sleep(3)
                elif self.mode == 'stallclose':          # E-A EA-C: Hello, the peer stops reading for stall_s seconds, then closes without draining
                    c.sendall(bep_hello()); time.sleep(self.stall_s)
                    self.log.append('closing after %.1fs without reading' % (time.time() - t0))
                else:
                    time.sleep(25)
                c.close()
            except Exception as e:
                self.log.append('server_error %s' % type(e).__name__)


def pause_watcher(ev_stop, dev, results, token='S2_[R]EADY'):
    """S2: when the probe reports S2_READY, pause our device on peer A (the peer then ends the connection)."""
    seen = hd('shell', 'hilog -x | grep -c "H0131bE1: %s"' % token, timeout=30).stdout.strip()
    base = int(seen) if seen.isdigit() else 0
    while not ev_stop.is_set():
        out = hd('shell', 'hilog -x | grep -c "H0131bE1: %s"' % token, timeout=30).stdout.strip()
        if out.isdigit() and int(out) > base:
            time.sleep(1.5)
            req = urllib.request.Request(X7.API['A'] + '/rest/system/pause?device=' + dev, method='POST', headers={'X-API-Key': X7.KEY})
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    results['pause_http'] = r.status
            except Exception as e:
                results['pause_http'] = 'error %s' % e
            return
        time.sleep(1)


def sha_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def judge(variant, ver, dev, lines, events, hostdir, logA='', result=None):
    """Expectations are fixed here, before the output of the run is read."""
    j = {}
    def put(k, observed, ok): j[k] = {'observed': observed, 'pass': bool(ok)}
    ours = [e for e in events if who(e) == dev]
    def n(t): return len([e for e in ours if e['type'] == t])
    put('probe_checks_ok', [l[-60:] for l in lines if 'CHECK' in l and 'FAIL' in l] or 'none failed', not any('CHECK' in l and 'FAIL' in l for l in lines))
    put('probe_done_without_failures', [l[-30:] for l in lines if 'DONE' in l or 'FATAL' in l], any(re.search(r'DONE run=2 fails=0$', l) for l in lines))
    if variant == 'eb':
        return judge_eb(j, put, lines, result)
    if variant == 'ea':
        return judge_ea(j, put, lines)
    if variant == 'ping':
        return judge_ping(j, put, lines, logA)
    scan = [l for l in lines if ' SCAN1 ' in l]
    s = scan[-1] if scan else ''
    if variant == 'encrypted':
        return judge_enc(j, put, lines, n, n('RemoteIndexUpdated'), logA)
    if variant == 'peerlink':
        return judge_pl(j, put, lines, n)
    put('scan_sees_both_files', s[-160:], 'x5-file.dat' in s and 'e1-multi.bin' in s)
    s2l = [l for l in lines if ' SCAN2 ' in l]
    s2 = s2l[-1] if s2l else ''
    def seqs(t):
        m = re.search(r'seqs=(\S+)', t); return m.group(1) if m else None
    sq = seqs(s)
    mx = max([int(x.split(':')[1]) for x in sq.split(',')]) if sq else None
    dbs = [int(result.get(k)) for k in ('db_sequence_before', 'db_sequence_after') if result and result.get(k) is not None]
    put('M02_second_connection_same_complete_view', [sq, seqs(s2)], sq is not None and sq == seqs(s2) and len(sq.split(',')) == 2 and 'unsupported=0' in s2 and 'viewComplete=true' in s2)
    put('M02_max_sequence_equals_peer_db_and_unchanged', {'scan_max': mx, 'db': dbs}, mx is not None and len(dbs) == 2 and dbs[0] == dbs[1] == mx)
    put('scan_view_complete', s[-100:], 'unsupported=0' in s and 'viewComplete=true' in s and 'restart=false' in s)
    for name in FILES:
        fl = [l for l in lines if ' FILE name=%s ' % name in l]
        host = sha_file(hostdir / name)
        size = str((hostdir / name).stat().st_size)
        got = fl[-1] if fl else ''
        m = re.search(r'size=(\d+) sha256=(\w+) readback=(\w+) blocks=(\d+)', got)
        put('file_%s_committed_hash_matches_host' % name, got[-230:],
            m and m.group(1) == size and m.group(2) == host and m.group(3) == host and 'status=committed' in got and 'diskCommitted=true' in got
            and 'restartRequired=false' in got and 'unsupported=0' in got and 'viewComplete=true' in got)
    put('multi_block_file', 'e1-multi.bin has 3 blocks of 128 KiB', any(' FILE name=e1-multi.bin ' in l and 'blocks=3' in l for l in lines))
    ab = [l for l in lines if ' ABSENT ' in l]
    a = ab[-1] if ab else ''
    put('absent_file_fails_closed', a[-200:], 'status=failed' in a and 'dir_created=false' in a and 'file not indexed' in a and 'restartRequired=false' in a)
    # the collector must have worked, in either variant
    put('collector_saw_connections', {t: n(t) for t in ('DeviceConnected', 'ClusterConfigReceived', 'DeviceDisconnected')},
        n('DeviceConnected') >= 4 and n('ClusterConfigReceived') >= 4)
    if variant == 'peerlink':
        return judge_pl(j, put, lines, n)
    ri = n('RemoteIndexUpdated')
    if variant == 'normal':
        put('E2_no_RemoteIndexUpdated_for_us', ri, ri == 0)
    else:
        put('E3_RemoteIndexUpdated_seen_for_us', ri, ri >= 1)
    return j


def judge_eb(j, put, lines, result):
    """E-B R03/R04/R05 on the production PinnedTlsTransport. Expectations fixed before the first run (see RESULT-E-B)."""
    def line(tag):
        l = [x for x in lines if re.search(r' %s ' % tag, x)]
        return l[-1] if l else ''
    def kv(t, k):
        m = re.search(r'\b%s=(\S+)' % k, t); return m.group(1) if m else None
    a, b1, b2, b3, b4, d1, d2, e, f = [line(t) for t in ('EB_A', 'EB_B1', 'EB_B2', 'EB_B3', 'EB_B4', 'EB_D1', 'EB_D2', 'EB_E', 'EB_F')]
    rx = [int(m.group(1)) for sv in (result.get('server_logs') or []) for m in [re.search(r'rx_bytes (\d+)', x) for x in sv] if m]
    put('EB_A_real_syncthing_pinned_session', a[-250:], 'first_type=0' in a and 'handover=true' in a and ' state=closed' in a and kv(a, 'writes') == '3' and 'verified_during=true' in a and 'close=confirmed' in a and 'uncertain=false' in a and kv(a, 'pending_native') == '0')
    put('EB_B1_foreign_pin_refused_nothing_sent_to_recorder', [b1[-120:], rx], 'res=PIN_MISMATCH' in b1 and kv(b1, 'writes') == '0' and len(rx) >= 1 and rx[0] == 0)
    put('EB_B2_control_recorder_sees_our_hello', [b2[-120:], rx], kv(b2, 'writes') not in (None, '0', '-1') and len(rx) >= 2 and rx[1] > 0)
    put('EB_B3_real_syncthing_foreign_pin_refused', b3[-160:], 'res=PIN_MISMATCH' in b3 and kv(b3, 'writes') == '0')   # the close outcome is RECORDED here, not asserted (E-B.1)
    put('EB_B4_incomplete_config_refused', b4[-120:], 'res=CONFIG_INVALID' in b4 and kv(b4, 'writes') == '0')
    def cf(t): return sum(int(m.group(2)) for m in re.finditer(r'CONNECT_FAILED/w0/close=(\w+)=(\d+);', t))
    put('EB_D1_native_tls_error_20_repetitions_no_crash', d1[-260:], 'n=20 ' in d1 and cf(d1) == 20)   # close outcomes and error-event stats are recorded, not asserted
    put('EB_D2_native_connect_error_20_repetitions_no_crash', d2[-260:], 'n=20 ' in d2 and cf(d2) == 20)
    g = line('EB_G')
    put('EB_G_close_during_pending_native_open', g[-300:], 'res=CLOSED' in g and 'verified=false' in g and kv(g, 'writes') == '0' and 0 <= int(kv(g, 'open_after_close_ms') or -1) < 1500
        and (('close=confirmed' in g and kv(g, 'pending_native') == '0') or ('close=uncertain_skipped' in g and 'uncertain=true' in g)))
    # E-C gate, EB-M07 natively (expectations fixed before the first EB_H run): the owner's close does not close the socket under the unsettled
    # native write (uncertain_skipped after the bounded wait), the write is counted while outstanding, its completion after the peer drains is
    # late, and nothing more is written. If the platform never stalls the write (stall_at=-1) the check fails: the scenario was not reached.
    h = line('EB_H')
    def num(t, k):
        v = kv(t, k); return int(v) if v is not None and re.fullmatch(r'-?\d+', v) else None
    put('EB_H_M07_close_does_not_close_under_unsettled_native_write', h[-480:], 'hs=ok' in h and (num(h, 'stall_at') or -1) >= 0 and 'err=uncertain:' in h
        and ' state=failed' in h and (num(h, 'unsettled') or 0) >= 1 and (num(h, 'pending_at_stall') or 0) >= 1 and 'close=uncertain_skipped' in h
        and 'uncertain=true' in h and 2500 <= (num(h, 'close_ms') or -1) <= 4500 and (num(h, 'pending_after_close') or 0) >= 1)
    put('EB_H_M07_late_completion_counted_no_write_after', h[-480:], re.search(r'drained: pending=0 late=([1-9]\d*) ', h) is not None
        and kv(h, 'writes_at_stall') is not None and kv(h, 'writes_at_stall') == kv(h, 'writes') and 'outcome=uncertain_skipped' in h)
    put('EB_E_R05_ping_answered_not_surfaced', e[-300:], 'result=timeout:receive deadline' in e and ' state=cluster' in e and kv(e, 'writes_after') is not None and int(kv(e, 'writes_after')) > int(kv(e, 'writes_before')) and kv(e, 'unsettled') == '0')
    put('EB_E_closed_after', [x[-40:] for x in lines if 'EB_E_CLOSE' in x], any('EB_E_CLOSE state=closed' in x for x in lines))
    put('EB_F_peer_end_terminal_no_io_one_owner', f[-330:], ('res=peer_closed:' in f or 'res=peer_gone:' in f) and (' state=closed' in f or ' state=failed' in f) and kv(f, 'writes') == kv(f, 'writes_after')
        and 'handover=true' in f and 'uncertain=false' in f and int(kv(f, 'close_ms') or 99999) < 4000 and int(kv(f, 'ms') or 99999) < 40000)
    return j


def judge_ea(j, put, lines, _unused=None):
    """E-A R01/R02. Expectations fixed before the run. EA-A/B/C use host TLS servers (synthetic peer: a Close before ClusterConfig, a silent
    drop and a stuck write are not producible on demand by a real Syncthing); EA-D uses the REAL Syncthing (peer ends the connection)."""
    def line(tag):
        l = [x for x in lines if re.search(r' %s ' % tag, x)]
        return l[-1] if l else ''
    def kv(t, k):
        m = re.search(r'\b%s=(\S+)' % k, t); return m.group(1) if m else None
    a, b, c, d = line('EA_A'), line('EA_B'), line('EA_C'), line('EA_D')
    put('EA_A_synthetic_close_before_clusterconfig', a[-260:], 'res=peer_closed:lab: closing before ClusterConfig' in a and ' state=closed' in a and 'handover1=true' in a and 'handover2=true' in a)
    put('EA_B_synthetic_drop_released_fast', b[-300:], 'res=peer_gone:socket' in b and ' state=failed' in b and kv(b, 'close_event_seen') == 'true'
        and kv(b, 'release_ms') not in (None, '-1') and int(kv(b, 'release_ms') or 99999) < 1000 and kv(b, 'calls') == kv(b, 'calls_after') and 'handover1=true' in b and 'handover2=true' in b)
    # Revised after the first live run (evidence ...T173850): the platform itself rejects a stuck write when the peer closes, so the first cause
    # is the native write error (uncertain), not our 'transport closed during a write' text; both are the same category and release at once.
    put('EA_C_synthetic_stuck_write_uncertain', c[-420:], 'res=uncertain:' in c and ' state=failed' in c and kv(c, 'close_event_seen') == 'true'
        and kv(c, 'release_ms') not in (None, '-1') and int(kv(c, 'release_ms') or 99999) < 1000 and 'blocked_at=' in c and kv(c, 'blocked_at') != '-1' and 'handover1=true' in c)
    put('EA_C_no_io_after_and_late_completion_only_counted', c[-420:], re.search(r'calls=(\d+) \| later: calls=(\d+)', c) is not None
        and re.search(r'calls=(\d+) \| later: calls=(\d+)', c).group(1) == re.search(r'calls=(\d+) \| later: calls=(\d+)', c).group(2))
    # Revised after the first live run: the real Syncthing sends a BEP Close ("device is paused") before the socket ends, so a clean closed state is correct.
    put('EA_D_real_syncthing_peer_end_released_fast', d[-300:], 'phase=waiting' in d and (' state=failed' in d or ' state=closed' in d) and ('res=peer_gone:' in d or 'res=peer_closed:' in d or 'res=uncertain:' in d)
        and kv(d, 'close_event_seen') == 'true' and int(kv(d, 'release_ms') or 99999) < 1000 and kv(d, 'calls') == kv(d, 'calls_after') and 'handover1=true' in d and 'handover2=true' in d)
    return j


def judge_ping(j, put, lines, logA):
    l = [x for x in lines if ' S5 ' in x]
    t = l[-1] if l else ''
    def kv(k):
        m = re.search(r'\b%s=(\S+)' % k, t); return m.group(1) if m else None
    put('M01_ping_never_surfaced', t[-300:], 'result=timeout:receive deadline' in t and 'state=cluster' in t)
    put('M01_peer_ping_answered', t[-300:], kv('calls_after') is not None and int(kv('calls_after')) > int(kv('calls_before')) and kv('ok') == kv('calls_after') and int(kv('rx_after')) > int(kv('rx_before')))
    put('M01_closed_after', [x[-40:] for x in lines if 'S5_CLOSE' in x], any('S5_CLOSE state=closed' in x for x in lines))
    return j


def judge_pl(j, put, lines, n):
    """E4. Expectations come from PEERLINK-LIFECYCLE.md (L1-L12), fixed before the run."""
    def line(tag):
        l = [x for x in lines if re.search(r' %s ' % tag, x)]
        return l[-1] if l else ''
    def kv(t, k):
        m = re.search(r'\b%s=(\S+)' % k, t); return m.group(1) if m else None
    s1, s2, s3, s4 = line('S1'), line('S2'), line('S3'), line('S4')
    put('S1_orderly_session_closed', s1[-300:], 'peer=syncthing' in s1 and 'hs_state=cluster' in s1 and 'first_type=0' in s1 and 'close_state=closed' in s1
        and 'error=' not in s1 and kv(s1, 'calls') == '3' and kv(s1, 'ok') == '3' and kv(s1, 'err') == '0' and 'handover1=true' in s1 and 'handover2=true' in s1
        and kv(s1, 'unsettled') == '0' and kv(s1, 'late') == '0')
    put('S2_peer_end_is_terminal_and_silent', s2[-330:], s2 != '' and 'stage=waiting' in s2 and 'NO_END_OBSERVED' not in s2 and (' state=closed' in s2 or ' state=failed' in s2)
        and kv(s2, 'calls_at_end') == kv(s2, 'calls_after') and 'handover1=true' in s2 and 'handover2=true' in s2 and (kv(s2, 'ms') or '99999').isdigit() and int(kv(s2, 'ms') or 99999) < 40000)
    put('S3_hello_deadline_uncertain_no_io_after', s3[-330:], 'err=uncertain:hello deadline' in s3 and ' state=failed' in s3 and kv(s3, 'calls_at_fail') == '1'
        and kv(s3, 'calls_after') == '1' and 'close_after_failure=none' in s3 and 'handover1=true' in s3 and 'handover2=true' in s3
        and 2800 <= int(kv(s3, 'ms') or 0) <= 6000)
    stall = kv(s4, 'stall_at_send')
    put('S4_stall_reached', s4[:200], stall is not None and stall != '-1' and 'hs=ok' in s4)
    put('S4_unsettled_then_late_completion', s4[-420:], 'err=uncertain:send deadline' in s4 and 'state0=failed' in s4 and int(kv(s4, 'unsettled0') or 0) >= 1 and kv(s4, 'late0') == '0'
        and '| after: state=failed' in s4 and int(kv(s4, 'late') or 0) >= 1 and kv(s4, 'calls') == kv(s4, 'calls0') and 'handover1=true' in s4 and 'handover2=true' in s4)
    return j


def judge_enc(j, put, lines, n, ri, logA):
    """E5. Scope: only what the REAL peer lets happen. It ends the relation itself before ClusterConfig, so neither the folder guard
    'unsupported_encrypted' nor the per-item transferable() is reached live; those stay on host fixtures and the synthetic peer."""
    es = [l for l in lines if 'ENC_SCAN' in l]; ef = [l for l in lines if 'ENC_FETCH' in l]
    s = es[-1] if es else ''; f = ef[-1] if ef else ''
    def ms(t):
        m = re.search(r' ms=(\d+)', t); return int(m.group(1)) if m else 10**9
    put('peer_log_shows_peer_closed_for_encryption', 'remote expects to exchange plain data' in logA,
        'remote expects to exchange plain data, but is configured to be encrypted' in logA)
    put('scan_fails_defined', s[-260:], s != '' and 'UNEXPECTED_SUCCESS' not in s and 'status=failed' in s and 'restart=false' in s and ms(s) < 20000)
    put('fetch_fails_defined_no_data', f[-300:], f != '' and 'terminal=failed' in f and 'status=failed' in f and 'diskCommitted=false' in f and 'result=false' in f
        and 'dir_created=false' in f and 'restartRequired=false' in f and ms(f) < 20000)
    put('no_index_was_sent_by_us', ri, ri == 0)
    return j


def run(ver, variant):
    W = X.work(ver)
    lock = open('/tmp/harmony-sync-live.lock', 'w')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    ts = time.strftime('%Y%m%dT%H%M%S')
    ev = HERE.parent / 'evidence' / ('live-emu-%s-%s-%s' % (variant, ver, ts))
    ev.mkdir(parents=True)
    hap = proj(ver, variant) / 'entry/build/default/outputs/default/entry-default-signed.hap'
    (ev / 'hap.sha256').write_text(hashlib.sha256(hap.read_bytes()).hexdigest() + '  entry-default-signed.hap\n')
    shutil.copy(W / 'meta.json', ev / 'meta.json')
    st = REPO / ('experiments/R018-interop/runtime/st-%s/syncthing' % ver)
    (ev / 'syncthing.sha256').write_text(hashlib.sha256(st.read_bytes()).hexdigest() + '  syncthing-%s\n' % ver)
    servers = []
    result, procs, crash_before, collector = {'start': ts, 'version': ver, 'variant': variant}, [], None, None
    lines, dev = [], None
    try:
        procs.append(X.start_st(ver, W / 'stA', 'A'))
        servers = []
        if variant == 'peerlink':
            servers = [LabServer(W, PORT_BH, 'silent'), LabServer(W, PORT_ST, 'stall')]
            for sv in servers: sv.start()
        if variant == 'eb':
            servers = [LabServer(W, PORT_RC, 'record'), LabServer(W, PORT_TH, 'tcphang'), LabServer(W, PORT_ST, 'stall', 14)]   # E-C gate: + EB_H (EB-M07)
            for sv in servers: sv.start()
        if variant == 'ea':
            servers = [LabServer(W, PORT_HC, 'closefirst'), LabServer(W, PORT_HD, 'drop'), LabServer(W, PORT_SC, 'stallclose', 14)]
            for sv in servers: sv.start()
        time.sleep(4)
        collector = Events(); collector.start()
        result['foreign_bundles_before'] = sorted(x.strip() for x in hd('shell', 'bm dump -a').stdout.split() if x.startswith('org.harmonysync.'))
        hd('uninstall', BUNDLE)
        i = hd('install', '-r', str(hap)); (ev / 'install.txt').write_text(i.stdout + i.stderr)
        assert 'success' in (i.stdout + i.stderr).lower(), i.stdout + i.stderr
        crash_before = set(re.findall(r'(?:js|cpp)crash-%s\S*\.log' % BUNDLE, hd('shell', 'ls /data/log/faultlog/faultlogger').stdout))
        l1 = X7.launch(1, ev, tag=TAG)
        m = [re.search(r'IDENTITY deviceId=(\S+)', l) for l in l1]; m = [x for x in m if x]
        dev = m[0].group(1) if m else None
        result['device_id'] = dev
        assert dev, 'no device id in launch 1'
        X7.teach_syncthing(dev, ver)
        stop_ev, wres = threading.Event(), {}
        if variant == 'peerlink':
            threading.Thread(target=pause_watcher, args=(stop_ev, dev, wres), daemon=True).start()
        if variant == 'eb':
            threading.Thread(target=pause_watcher, args=(stop_ev, dev, wres, 'EB_[R]EADY'), daemon=True).start()
        if variant == 'ea':
            threading.Thread(target=pause_watcher, args=(stop_ev, dev, wres, 'EA_[R]EADY'), daemon=True).start()
        if variant in ('normal', 'overlay'):
            result['db_sequence_before'] = X7.rest('GET', '/rest/db/status?folder=x5').get('sequence')
        lines = X7.launch(2, ev, tag=TAG, ticks=480 if variant == 'eb' else (300 if variant in ('ping', 'ea') else 120))
        if variant in ('normal', 'overlay'):
            result['db_sequence_after'] = X7.rest('GET', '/rest/db/status?folder=x5').get('sequence')
        stop_ev.set(); result['pause'] = wres
        if variant in ('peerlink', 'ea', 'eb'):
            time.sleep(1)
            for sv in servers: sv.stop = True
            result['server_logs'] = [sv.log for sv in servers]
        time.sleep(3)
    finally:
        if collector: collector.stop = True; time.sleep(2.5)
        for p, log in procs:
            try:
                os.killpg(os.getpgid(p.pid), signal.SIGTERM); p.wait(timeout=20)
            except Exception:
                pass
            log.close()
        hd('shell', 'aa force-stop ' + BUNDLE)
        new = sorted(set(re.findall(r'(?:js|cpp)crash-%s\S*\.log' % BUNDLE, hd('shell', 'ls /data/log/faultlog/faultlogger').stdout)) - (crash_before or set()))
        result['new_crash_logs'] = new
        for nme in new:
            tmp = ev / ('.' + nme)
            hd('file', 'recv', '/data/log/faultlog/faultlogger/' + nme, str(tmp))
            if tmp.exists():
                (ev / (nme + '.head.txt')).write_text(tmp.read_text(errors='replace').split('\nHiLog:')[0]); tmp.unlink()
        (ev / 'uninstall.txt').write_text(hd('uninstall', BUNDLE).stdout)
        result['foreign_bundles_after'] = sorted(x.strip() for x in hd('shell', 'bm dump -a').stdout.split() if x.startswith('org.harmonysync.'))
    (ev / 'syncthing-A.log').write_text((W / 'stA/syncthing.log').read_text(errors='replace'))
    events = collector.events if collector else []
    (ev / 'events.json').write_text(json.dumps([{'id': e['id'], 'type': e['type'], 'device': who(e), 'time': e.get('time')} for e in events], indent=1))
    result['collector_errors'] = collector.errors if collector else None
    judgement = judge(variant, ver, dev, lines, events, W / 'stA/folder', (W / 'stA/syncthing.log').read_text(errors='replace'), result) if dev else {}
    judgement['no_new_crash'] = {'observed': new, 'pass': new == []}
    judgement['foreign_bundles_unchanged'] = {'observed': [result['foreign_bundles_before'], result['foreign_bundles_after']],
                                              'pass': [b for b in result['foreign_bundles_before'] if b != BUNDLE] == [b for b in result['foreign_bundles_after'] if b != BUNDLE]}
    result['judgement'] = judgement
    result['all_pass'] = bool(judgement) and all(v['pass'] for v in judgement.values())
    (ev / 'result.json').write_text(json.dumps(result, indent=2))
    print('\n'.join('%-52s %s %s' % (k, 'PASS' if v['pass'] else 'FAIL', '' if v['pass'] else v['observed']) for k, v in judgement.items()))
    print('all_pass', result['all_pass'], 'evidence', ev)


if __name__ == '__main__':
    {'prepare': prepare, 'build': build, 'run': run}[sys.argv[1]](sys.argv[2], sys.argv[3])
