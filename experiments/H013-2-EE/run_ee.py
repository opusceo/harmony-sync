#!/usr/bin/env python3
"""H013.2 E-E: the first transfers from Harmony Sync (lab executor EeLab + production Responder, labRun only in the scratch bundle) to a
REAL Syncthing (1.27.2 or 2.1.2) on the host, with independent verification on the host.

usage: python3 experiments/H013-2-EE/run_ee.py prepare <ver> <scenario>   scratch project + Syncthing home (no emulator)
       python3 experiments/H013-2-EE/run_ee.py build   <ver>              ArkTS build of the scratch project (no emulator)
       python3 experiments/H013-2-EE/run_ee.py host    <ver> <scenario>   E-E0 dry run: the SAME plans through Node (ee_host_interop.mjs)
                                                                           against the real Syncthing on the host; no emulator
       python3 experiments/H013-2-EE/run_ee.py run     <ver> <scenario>   emulator (needs the live lock, hdc, a built HAP)
       python3 experiments/H013-2-EE/run_ee.py analyze <evidence dir>     verdict from the stored evidence only
scenarios: ee1 ee2 ee3 ee4a ee4b ee5 (plans in plans/<scenario>/plan-<n>.txt, expectations in EXPECT below, fixed before any run).
env: H017_SCRATCH (signing profile h017lab.p7b, outside the repository). Everything heavy runs at nice 19, one process at a time.

Independent verification: the expected SHA-256 of every source is computed HERE (ee_synth.py, its own implementation of the synthetic
content) and compared with the file Syncthing wrote into its folder (read by this script, never by the app). Syncthing's own view comes
from its REST API (db/file: version vector, size). The relay (E-E4A) sees TLS ciphertext only: it cuts after a number of encrypted bytes and
never claims where a BEP Response begins or ends; "mid-transfer" is shown independently by the peer's temporary file at the cut.
"""
import base64, fcntl, hashlib, json, os, re, shutil, socket, struct, subprocess, sys, threading, time, urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
LIVE = REPO / 'experiments/H013-1B/live'
sys.path.insert(0, str(LIVE)); sys.path.insert(0, str(HERE))
import run_t1 as T  # noqa: E402
from ee_synth import synth_sha256, synth_bytes  # noqa: E402

X, hd, BUNDLE = T.X, T.hd, T.BUNDLE
TAG = 'H013EE'
FOLDER = 'x5'                                   # the folder id run_x5 configures on Syncthing A
PORT_PEER = X.PORTS['A'][0]                     # Syncthing A listens here (127.0.0.1)
API = 'http://127.0.0.1:%d' % X.PORTS['A'][1]
KEY = 'x5-lab-only-apikey'
PORT_RELAY, PORT_SYN = 22991, 22992
SANDBOX = '/data/app/el2/100/base/%s/haps/entry/files' % BUNDLE
EVROOT = HERE / 'evidence'
NODE = os.environ.get('H013_NODE', str(Path.home() / '.nvm/versions/node/v24.22.3/bin/node'))
LAUNCHES = {'ee1': 1, 'ee2': 1, 'ee3': 1, 'ee4a': 1, 'ee4a-hard': 1, 'ee4b': 2, 'ee4b-core': 2, 'ee5': 1, 'p2-restart': 2,
            'ee5-slow': 1, 'ee5-third': 1, 'ee5-enc': 1, 'ee5-pin': 1}
CAP_S = {'ee1': 150, 'ee2': 300, 'ee3': 300, 'ee4a': 240, 'ee4a-hard': 150, 'ee4b': 150, 'ee4b-core': 180, 'ee5': 300, 'p2-restart': 150,
         'ee5-slow': 180, 'ee5-third': 120, 'ee5-enc': 120, 'ee5-pin': 180}
RELAY_MODE = {'ee4a': 'quiesce', 'ee4a-hard': 'stall', 'ee5-slow': 'freeze', 'ee5-third': 'pass', 'ee5-enc': 'pass', 'ee5-pin': 'pass'}
RELAY_CUT_UP_BYTES = 3 * 1048576                # E-E4A: the first relayed connection is cut after this many ENCRYPTED bytes up
RELAY_FREEZE_MS = 15000                         # ee5-slow (R14): the app's bytes are not read for this long, then the relay reads again (no RST)
RELAY_STALL_MS = 1500                           # ee4a-hard: after the threshold the app's bytes are no longer read; reset after this long
RELAY_QUIET_MS = 1000                           # ee4a: after the threshold, Syncthing's bytes are held back; reset after this much upward quiet
KILL_AT_TMP_BYTES = 2 * 1048576                 # E-E4B: the app is force-stopped when the peer's temporary file holds this many ALLOCATED bytes
                                                # (Syncthing pre-sizes the temporary file to the full length, so its size says nothing)


def work(ver):
    return X.work(ver)


def proj(ver):
    return work(ver) / 'proj-ee'


def plans(scen):
    d = HERE / 'plans' / scen
    return [d / ('plan-%d.txt' % n) for n in range(1, LAUNCHES[scen] + 1)]


def plan_files(scen):
    """{name: (seed, size)} of the LAST generation that names each file, from the plan text (host side, independent of the app)."""
    files, gens = {}, []
    for p in plans(scen):
        for line in p.read_text().splitlines():
            t = line.split('#')[0].split()
            if t and t[0] == 'gen':
                g = {'label': t[1], 'files': {}}
                for tok in t[2:]:
                    if tok.count(':') == 2:
                        name, size, seed = tok.split(':'); g['files'][name] = (int(seed), int(size))
                gens.append(g)
                files.update(g['files'])
    return files, gens


def short_text(local_hex):
    """Syncthing's text form of a short device ID (first 8 bytes, base32, 7 characters). Taken from the Syncthing source, verified by run 1."""
    return base64.b32encode(bytes.fromhex(local_hex)[:8]).decode()[:7]


# ------------------------------------------------------------------------------------------------------------------------- prepare

def prepare(ver, scen):
    assert scen in LAUNCHES, 'unknown scenario'
    X.prepare(ver)                                  # certificates, Syncthing homes A/B (knowing our device), base scratch project
    W = work(ver)
    # Syncthing A becomes the receiving peer: folder x5 receive-only and empty (only the marker); B is never started
    cfg = W / 'stA/config.xml'
    root = ET.parse(cfg).getroot()
    f = [x for x in root.findall('folder') if x.get('id') == FOLDER][0]
    f.set('type', 'receiveonly')
    for x in f.findall('pullerMaxPendingKiB'):
        f.remove(x)
    if scen == 'ee4a':
        # lab peer setting, ee4a only: an explicit window of outstanding requests (16 MiB) with a 40 MiB file, so holding Syncthing's bytes
        # back stops the transfer part-way. Run 2 of ee4a: with 1024 KiB the whole 8 MiB file was still requested at once (Syncthing seems
        # to raise a small value; taken from its source, not verified), so the cut came after the end.
        ET.SubElement(f, 'pullerMaxPendingKiB').text = '16384'
    if scen == 'ee5-third':
        # R15 (F12): the folder is shared with a THIRD device as well (Syncthing B's identity; B is never started). Syncthing lists every
        # device of the folder in its ClusterConfig, whether connected or not.
        sys.path.insert(0, str(REPO / 'experiments/H017-1'))
        from deviceid import device_id  # noqa: E402
        pem = (W / 'stB/cert.pem').read_text()
        der = base64.b64decode(''.join(l for l in pem.splitlines() if not l.startswith('-----')))
        third = device_id(der)
        dev = ET.SubElement(root, 'device', {'id': third, 'name': 'ee-third-lab', 'compression': 'metadata', 'introducer': 'false'})
        ET.SubElement(dev, 'address').text = 'dynamic'
        ET.SubElement(f, 'device', {'id': third, 'introducedBy': ''})
        (W / 'ee-third-device.txt').write_text(third)
    if scen == 'ee5-enc':
        # R16: the peer's folder is encrypted (same edit as E5 / run_e1.py 'encrypted': type receiveencrypted and a folder-level password)
        f.set('type', 'receiveencrypted')
        ET.SubElement(f, 'encryptionPassword').text = 'ee5-lab-only'
    ET.ElementTree(root).write(cfg, encoding='utf-8', xml_declaration=True)
    for x in (W / 'stA/folder').iterdir():
        if x.name != '.stfolder':
            x.unlink() if x.is_file() else shutil.rmtree(x)
    # the synthetic BEP peer of E-E5 has its own certificate (pinned separately)
    X.sh(['openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', str(W / 'syn.key')], check=True)
    X.sh(['openssl', 'req', '-new', '-x509', '-key', str(W / 'syn.key'), '-days', '30', '-subj', '/CN=syncthing', '-addext',
          'basicConstraints=critical,CA:FALSE', '-out', str(W / 'syn.pem')], check=True)
    raw = W / 'ee-raw'
    shutil.rmtree(raw, ignore_errors=True); raw.mkdir()
    shutil.copy(W / 'stA/cert.pem', raw / 'ca-peer.pem'); (raw / 'pin-peer.hex').write_text(X.sha_der(W / 'stA/cert.pem'))
    shutil.copy(W / 'syn.pem', raw / 'ca-syn.pem'); (raw / 'pin-syn.hex').write_text(X.sha_der(W / 'syn.pem'))
    shutil.copy(W / 'client.pem', raw / 'client.pem'); shutil.copy(W / 'client.key', raw / 'client.key')
    (raw / 'local.hex').write_text(X.sha_der(W / 'client.pem'))
    (raw / 'folder.txt').write_text(FOLDER)
    (raw / 'port-peer.txt').write_text(str(PORT_PEER)); (raw / 'port-relay.txt').write_text(str(PORT_RELAY)); (raw / 'port-syn.txt').write_text(str(PORT_SYN))
    for n, p in enumerate(plans(scen), 1):
        shutil.copy(p, raw / ('plan-%d.txt' % n))
    # scratch project: the base project with the REAL app/core, plus the lab executor in the scratch core only
    p = proj(ver)
    if p.exists():
        shutil.rmtree(p)
    shutil.copytree(W / 'proj', p, symlinks=True, ignore=shutil.ignore_patterns('build', '.hvigor', 'oh_modules'))
    shutil.rmtree(p / 'core')
    shutil.copytree(REPO / 'app/core', p / 'core', symlinks=True, ignore=shutil.ignore_patterns('build', '.hvigor', 'oh_modules'))
    (p / 'core/src/main/ets/lab').mkdir()
    shutil.copy(HERE / 'EeLab.ets', p / 'core/src/main/ets/lab/EeLab.ets')
    with open(p / 'core/Index.ets', 'a') as idx:
        idx.write("\n// H013.2 E-E lab executor: SCRATCH project only (run_ee.py), never in app/\n"
                  "export { EeExecutor, EePlatform, EeStep, EeFileSpec, EeSessionSummary, VersionLedger, parsePlan, shortIdOf, synthChunk, generationIdOf } "
                  "from './src/main/ets/lab/EeLab';\n")
    pages = p / 'entry/src/main/ets/pages'
    shutil.rmtree(pages); pages.mkdir()
    shutil.copy(HERE / 'EEProbe.ets', pages / 'EEProbe.ets')
    (pages / 'Index.ets').write_text("import { EEProbe } from './EEProbe';\n@Entry\n@Component\nstruct Index {\n  build() { Column() { EEProbe() }.width('100%').height('100%') }\n}\n")
    rf = p / 'entry/src/main/resources/rawfile'
    shutil.rmtree(rf, ignore_errors=True)
    shutil.copytree(raw, rf / 'ee')
    inputs = {str(q.relative_to(p)): hashlib.sha256(q.read_bytes()).hexdigest() for q in sorted((p / 'core/src/main/ets').rglob('*.ets'))}
    inputs['entry/src/main/ets/pages/EEProbe.ets'] = hashlib.sha256((pages / 'EEProbe.ets').read_bytes()).hexdigest()
    (W / 'ee-inputs.json').write_text(json.dumps(inputs, indent=1))
    (W / 'ee-scenario.txt').write_text(scen)
    print('prepared', p, 'scenario', scen)


def build(ver):
    p = proj(ver)
    env = dict(os.environ, DEVECO_SDK_HOME=str(X.SDK / 'sdk'), JAVA_HOME=os.environ.get('JAVA_HOME', '/usr/lib/jvm/java-21-openjdk-amd64'),
               PATH=':'.join([str(X.SDK / 'tool/node/bin'), str(X.SDK / 'bin'), os.environ['PATH']]))
    nice = ['nice', '-n', '19']
    subprocess.run(nice + ['ohpm', 'install', '--all'], cwd=p, env=env, capture_output=True, text=True, timeout=300, check=True)
    r = subprocess.run(nice + ['hvigorw', 'assembleHap', '--mode', 'module', '-p', 'product=default', '-p', 'buildMode=debug', '--no-daemon'],
                       cwd=p, env=env, capture_output=True, text=True, timeout=1200)
    (work(ver) / 'build-ee.log').write_text(r.stdout[-8000:] + r.stderr[-4000:])
    assert r.returncode == 0 and 'BUILD SUCCESSFUL' in r.stdout, 'build failed (see build-ee.log in the work directory)'
    (work(ver) / 'ee-built.txt').write_text(time.strftime('%Y%m%dT%H%M%S'))
    print('BUILD SUCCESSFUL ee')


# ------------------------------------------------------------------------------------------------------------- host apparatus

def rest(path):
    req = urllib.request.Request(API + path, headers={'X-API-Key': KEY})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read() or b'null')


class Events(threading.Thread):
    """Every Syncthing event of peer A for the whole run (long poll)."""
    def __init__(self):
        super().__init__(daemon=True); self.events, self.stop, self.errors = [], False, 0

    def run(self):
        since = 0
        while not self.stop:
            try:
                for e in rest('/rest/events?since=%d&timeout=2' % since) or []:
                    since = max(since, e['id']); self.events.append(e)
            except Exception:
                self.errors += 1; time.sleep(0.5)


class FolderWatch(threading.Thread):
    """Samples the peer folder every 0.25 s: every entry (temporary files included) with size; SHA-256 of a regular file when it changed.
    This is the host's own view of what Syncthing wrote; the app never reads it."""
    def __init__(self, folder, on_sample=None):
        super().__init__(daemon=True); self.folder, self.on_sample = folder, on_sample
        self.timeline, self.stop, self.last = [], False, {}

    def snap(self):
        cur = {}
        for x in self.folder.iterdir():
            if x.name == '.stfolder':
                continue
            try:
                st = x.stat()
            except FileNotFoundError:
                continue
            cur[x.name] = (st.st_size, st.st_mtime_ns, st.st_blocks * 512)
        return cur

    def run(self):
        while not self.stop:
            cur = self.snap()
            if cur != self.last:
                entry = {'host_ms': T.now_ms(), 'entries': {}}
                for n, (size, _, alloc) in cur.items():
                    e = {'size': size, 'alloc': alloc}
                    if not n.startswith('.syncthing.') and (n not in self.last or self.last[n] != cur[n]):
                        try:
                            e['sha256'] = hashlib.sha256((self.folder / n).read_bytes()).hexdigest()
                        except OSError:
                            e['sha256'] = 'unreadable'
                    entry['entries'][n] = e
                self.timeline.append(entry); self.last = cur
            if self.on_sample:
                self.on_sample(cur)
            time.sleep(0.25)


class Relay(threading.Thread):
    """E-E4A: plain TCP relay 127.0.0.1:PORT_RELAY -> Syncthing. It carries TLS ciphertext and knows nothing of BEP (byte counts and quiet
    time only). Only the FIRST connection is cut; later connections are relayed untouched.
      mode 'quiesce' (ee4a): when cut_up encrypted bytes went up (app -> Syncthing), the relay stops passing Syncthing's bytes down (so no new
        Request reaches the app), waits until nothing went up for RELAY_QUIET_MS (the app has no write in flight that the relay can see),
        then resets both sides (RST). The peer's temporary file at the cut shows independently that the transfer was not complete.
      mode 'hard': reset at the threshold, in the middle of the upward flow. Native run ee4a-hard-emu-1.27.2-20261210T162032 showed that on
        the emulator this lands BETWEEN writes (every native write had already settled: the kernel took the bytes), so it is kept only for
        the record.
      mode 'stall' (ee4a-hard since 10. 12.): at the threshold the relay stops READING the app's bytes (Syncthing's Requests still go down),
        so the TCP window and the socket buffers fill and a native write of the app cannot settle; after RELAY_STALL_MS both sides are reset.
        The relay still sees ciphertext only; whether a write was in flight is shown by the app's own TimingPort (failed/unsettled), not
        by the relay.
      mode 'freeze' (ee5-slow, R14): like 'stall' but WITHOUT a reset: after RELAY_FREEZE_MS the relay reads the app's bytes again (a peer
        that stops reading and later reads on), so a stuck native write can settle late, after the app has decided.
      mode 'pass' (ee5-third, ee5-enc, ee5-pin): nothing is held or cut; the relay only counts connections and bytes (independent count
        of the attempts the app made)."""
    def __init__(self, cut_up, folder, mode):
        super().__init__(daemon=True); self.cut_up, self.folder, self.mode = cut_up, folder, mode
        self.log, self.n, self.stop = [], 0, False
        self.ls = socket.socket(); self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if mode in ('stall', 'freeze'):
            self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)   # inherited by the accepted socket: the window fills sooner
        self.ls.bind(('127.0.0.1', PORT_RELAY)); self.ls.listen(4); self.ls.settimeout(1)

    def run(self):
        while not self.stop:
            try:
                a, _ = self.ls.accept()
            except OSError:
                continue
            self.n += 1
            threading.Thread(target=self.pump, args=(a, self.n), daemon=True).start()

    def pump(self, a, n):
        b = socket.create_connection(('127.0.0.1', PORT_PEER))
        st = {'conn': n, 'mode': self.mode if n == 1 else 'pass', 'up': 0, 'down': 0, 'down_held': 0, 'cut': False, 'opened_ms': T.now_ms()}
        self.log.append(st)
        cut_at = self.cut_up if (n == 1 and self.mode != 'pass') else None
        stop = threading.Event(); hold = threading.Event(); last_up = [time.time()]
        lock = threading.Lock()

        def cut(why):
            with lock:
                if st['cut']:
                    return
                st['cut'] = True; st['cut_ms'] = T.now_ms(); st['up_at_cut'] = st['up']; st['cut_reason'] = why
                st['peer_folder_at_cut'] = {x.name: {'size': x.stat().st_size, 'alloc': x.stat().st_blocks * 512}
                                            for x in self.folder.iterdir() if x.name != '.stfolder'}
            stop.set()
            # RST on both sides. close() alone does not end a connection while another thread is blocked in recv() on it (run 1 of ee4a
            # showed it), so: linger 0, shutdown (wakes the blocked reader), then close (with linger 0 the kernel sends RST).
            for s in (a, b):
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                except OSError:
                    pass
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    s.close()
                except OSError:
                    pass

        def quiet_watch():
            while not stop.is_set():
                if hold.is_set() and time.time() - last_up[0] >= RELAY_QUIET_MS / 1000.0:
                    st['quiet_ms_before_cut'] = int((time.time() - last_up[0]) * 1000)
                    cut('quiet'); return
                time.sleep(0.05)

        def one(src, dst, key):
            while not stop.is_set():
                try:
                    d = src.recv(65536)
                except OSError:
                    break
                if not d:
                    break
                if key == 'up':
                    last_up[0] = time.time()
                    if cut_at is not None and not st.get('resumed') and st['up'] + len(d) >= cut_at and not hold.is_set():
                        if self.mode == 'hard':
                            cut('threshold'); break
                        if self.mode == 'freeze':
                            st[key] += len(d)
                            try:
                                dst.sendall(d)
                            except OSError:
                                pass
                            st['freeze_ms'] = T.now_ms(); st['freeze_up'] = st['up']
                            if stop.wait(RELAY_FREEZE_MS / 1000.0):
                                break
                            st['resume_ms'] = T.now_ms(); st['resumed'] = True   # read on (drain), relay normally from now on
                            continue
                        if self.mode == 'stall':
                            st[key] += len(d)
                            try:
                                dst.sendall(d)
                            except OSError:
                                pass
                            st['stall_ms'] = T.now_ms()
                            threading.Timer(RELAY_STALL_MS / 1000.0, lambda: cut('stall')).start()
                            stop.wait(); break                    # the app's bytes are not read any more until the reset
                        st['hold_ms'] = T.now_ms(); hold.set()
                if key == 'down' and hold.is_set():
                    st['down_held'] += len(d); continue          # Syncthing's bytes are not passed on any more (no new Request)
                st[key] += len(d)
                try:
                    dst.sendall(d)
                except OSError:
                    break
            stop.set()
            if not st['cut']:
                for s in (a, b):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
            st['closed_ms'] = T.now_ms()

        threads = [threading.Thread(target=one, args=(a, b, 'up'), daemon=True), threading.Thread(target=one, args=(b, a, 'down'), daemon=True)]
        if cut_at is not None and self.mode == 'quiesce':
            threads.append(threading.Thread(target=quiet_watch, daemon=True))
        for t in threads:
            t.start()
        for t in threads:
            t.join()


def start_synthetic(W, ev):
    log = ev / 'synthetic-peer.jsonl'
    p = subprocess.Popen(['nice', '-n', '19', NODE, str(HERE / 'ee_synthetic_peer.mjs'), str(PORT_SYN), str(W / 'syn.pem'), str(W / 'syn.key'),
                          FOLDER, str(log), 'kinds2=size-2MiB'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        if log.exists() and 'listening' in log.read_text():
            break
        time.sleep(0.1)
    return p


# 'encryption consistency|plain data': R16 (2.1.2 logs 'Failed to verify encryption consistency', run ee5-enc-emu-2.1.2-…T164513)
SYNC_LOG_KEEP = re.compile(r'encryption consistency|plain data|index ID|IndexID|index id|indexid=|Puller|pull|Finished syncing|Device .* client is|Established|Connection to .* closed|'
                           r'Lost connection|sync-conflict|INFO: .*folder', re.I)


def collect_peer(ev, W, names, local_hex):
    out = {'files': {}, 'db_file': {}, 'status': None, 'conflicts': [], 'tmp_left': []}
    folder = W / 'stA/folder'
    for x in folder.iterdir():
        if x.name == '.stfolder':
            continue
        if x.name.startswith('.syncthing.') and x.name.endswith('.tmp'):
            out['tmp_left'].append({'name': x.name, 'size': x.stat().st_size})
        elif '.sync-conflict-' in x.name:
            out['conflicts'].append(x.name)
        else:
            out['files'][x.name] = {'size': x.stat().st_size, 'sha256': hashlib.sha256(x.read_bytes()).hexdigest()}
    for n in names:
        try:
            out['db_file'][n] = rest('/rest/db/file?folder=%s&file=%s' % (FOLDER, n))
        except Exception as e:
            out['db_file'][n] = {'error': type(e).__name__}
    try:
        out['status'] = rest('/rest/db/status?folder=%s' % FOLDER)
    except Exception as e:
        out['status'] = {'error': type(e).__name__}
    out['short_text_expected'] = short_text(local_hex)
    return out


def scenario_env(ver, scen, mode):
    W = work(ver)
    assert (W / 'ee-scenario.txt').read_text() == scen, 'prepare this scenario first'
    ts = time.strftime('%Y%m%dT%H%M%S')
    ev = EVROOT / ('%s-%s-%s-%s' % (scen, mode, ver, ts)); ev.mkdir(parents=True)
    return W, ev, ts


def wait_quiet(watch, seconds=6, cap=60):
    """Waits until the peer folder did not change for `seconds` (bounded); Syncthing finishes its pull asynchronously."""
    t0 = time.time()
    while time.time() - t0 < cap:
        last = watch.timeline[-1]['host_ms'] if watch.timeline else 0
        if T.now_ms() - last > seconds * 1000:
            return True
        time.sleep(0.5)
    return False


def common_start(W, ev, scen, kill_cb=None):
    inc = 19 - os.getpriority(os.PRIO_PROCESS, 0)
    if inc > 0:
        os.nice(inc)                                # Syncthing, relay and the synthetic peer inherit the low priority
    st, stlog = X.start_st(work_version(W), W / 'stA', 'A')
    evs = Events(); evs.start()
    watch = FolderWatch(W / 'stA/folder', on_sample=kill_cb); watch.start()
    relay = Relay(RELAY_CUT_UP_BYTES, W / 'stA/folder', RELAY_MODE.get(scen, 'quiesce')); relay.start()
    syn = start_synthetic(W, ev)
    return st, stlog, evs, watch, relay, syn


def work_version(W):
    return W.name.split('-', 1)[1]


def common_stop(W, ev, scen, result, st, stlog, evs, watch, relay, syn):
    wait_quiet(watch)
    names = sorted(plan_files(scen)[0])
    result['peer'] = collect_peer(ev, W, names, (W / 'ee-raw/local.hex').read_text())
    watch.stop = True; relay.stop = True; evs.stop = True
    time.sleep(1)
    syn.terminate()
    try:
        syn.wait(5)
    except Exception:
        syn.kill()
    st.terminate()
    try:
        st.wait(20)
    except Exception:
        st.kill()
    stlog.close()
    result['relay'] = relay.log
    if (W / 'ee-third-device.txt').exists() and scen == 'ee5-third':
        result['third_device'] = (W / 'ee-third-device.txt').read_text()
    result['peer_folder_config'] = {k: v for k, v in [x for x in ET.parse(W / 'stA/config.xml').getroot().findall('folder')
                                                      if x.get('id') == FOLDER][0].attrib.items() if k in ('id', 'type')}
    result['peer_folder_devices'] = [d.get('id') for d in [x for x in ET.parse(W / 'stA/config.xml').getroot().findall('folder')
                                                         if x.get('id') == FOLDER][0].findall('device')]
    result['peer_timeline'] = watch.timeline
    ours = (W / 'ee-raw/local.hex').read_text()
    result['events'] = [{'type': e['type'], 'time': e.get('time', ''), 'data': e.get('data') if e['type'] in
                         ('ItemFinished', 'ItemStarted', 'DeviceConnected', 'DeviceDisconnected', 'FolderCompletion', 'RemoteIndexUpdated',
                          'FolderErrors', 'FolderSummary', 'ClusterConfigReceived') else None} for e in evs.events]
    log = (W / 'stA/syncthing.log').read_text(errors='replace')
    (ev / 'syncthing-filtered.txt').write_text('\n'.join(l for l in log.splitlines() if SYNC_LOG_KEEP.search(l)) + '\n')
    result['our_device_id_sha256'] = ours
    (ev / 'result.json').write_text(json.dumps(result, indent=1))
    verdict = analyze(ev)
    print(json.dumps(verdict, indent=1))
    print('evidence', ev)


def host(ver, scen):
    """E-E0: the same plans through Node + node:tls against the real Syncthing (no emulator, no HAP). One node process per 'launch'."""
    W, ev, ts = scenario_env(ver, scen, 'host')
    sandbox = W / 'ee-host-sandbox'
    shutil.rmtree(sandbox, ignore_errors=True)
    result = {'start': ts, 'version': ver, 'scenario': scen, 'mode': 'host (Node + node:tls + real Syncthing; NOT native)',
              'plans': {p.name: p.read_text() for p in plans(scen)}, 'launches': []}
    proc = {'p': None, 'killed': False}

    def kill_cb(cur):
        if scen in ('ee4b', 'ee4b-core') and proc['p'] is not None and not proc['killed'] and proc.get('n') == 1:
            tmp = [al for n, (_, _, al) in cur.items() if n.startswith('.syncthing.')]
            if tmp and max(tmp) >= KILL_AT_TMP_BYTES:
                proc['killed'] = True; proc['kill_ms'] = T.now_ms(); proc['kill_tmp'] = max(tmp); proc['p'].kill()
    st, stlog, evs, watch, relay, syn = common_start(W, ev, scen, kill_cb)
    try:
        for n, plan in enumerate(plans(scen), 1):
            jf = ev / ('journal-run%d.txt' % n)
            t0 = T.now_ms()
            proc['n'] = n
            proc['p'] = subprocess.Popen(['nice', '-n', '19', NODE, str(HERE / 'ee_host_interop.mjs'), str(W / 'ee-raw'), str(plan), str(sandbox), str(jf)],
                                         stdout=subprocess.DEVNULL, stderr=open(ev / ('stderr-run%d.txt' % n), 'w'))
            try:
                rc = proc['p'].wait(CAP_S[scen])
            except subprocess.TimeoutExpired:
                proc['p'].kill(); rc = 'cap'
            result['launches'].append({'n': n, 'host_start_ms': t0, 'rc': rc, 'killed': proc['killed'] if n == 1 else False,
                                       'kill_ms': proc.get('kill_ms') if n == 1 else None, 'kill_tmp_bytes': proc.get('kill_tmp') if n == 1 else None})
            wait_quiet(watch, 4, 30)
            if scen == 'p2-restart':
                result['launches'][-1]['peer_after'] = peer_snapshot(W, sorted(plan_files(scen)[0]))
        if scen in ('ee4b-core', 'p2-restart'):
            dbs = sorted(sandbox.rglob(EE_CATALOG))
            result['catalog_boot'] = catalog_boot(dbs[0]) if dbs else {'error': 'catalog not found'}
        if scen == 'p2-restart':
            dbs = sorted(sandbox.rglob(EE_CATALOG))
            anc = sorted(sandbox.rglob(EE_CATALOG + '.version-anchor'))
            result['catalog_versions'] = catalog_versions(dbs[0], anc[0] if anc else None) if dbs else {'error': 'catalog not found'}
    finally:
        common_stop(W, ev, scen, result, st, stlog, evs, watch, relay, syn)


EE_CATALOG = 'ee-outbound.db'


def peer_snapshot(W, names):
    """P2: Syncthing's side after one launch, read by THIS script: inode, mtime and SHA-256 of each file of the folder, and the version
    vector Syncthing records for it (REST db/file). A file Syncthing pulls again is replaced (new inode); one it does not keeps it."""
    out = {}
    folder = W / 'stA/folder'
    for n in names:
        x = folder / n
        d = {}
        if x.exists():
            st = x.stat()
            d = {'ino': st.st_ino, 'mtime_ns': st.st_mtime_ns, 'size': st.st_size, 'sha256': hashlib.sha256(x.read_bytes()).hexdigest()}
        try:
            f = rest('/rest/db/file?folder=%s&file=%s' % (FOLDER, n))
            d['version'] = ((f.get('global') or {}).get('version')) or ((f.get('local') or {}).get('version'))
        except Exception as e:
            d['version_error'] = type(e).__name__
        out[n] = d
    return out


def catalog_versions(db, anchor):
    """P2: the version state, the generation epochs and the file versions, read by THIS script from the app's catalog file, and the
    anchor next to it. Only the epoch, the phase and a 8-character instance prefix are kept; the files themselves are not stored."""
    import sqlite3
    c = sqlite3.connect('file:%s?mode=ro' % db, uri=True)
    try:
        st = c.execute('SELECT short_id, instance_id, last_epoch FROM version_state').fetchall()
        gv = c.execute('SELECT generation_id, epoch FROM generation_versions ORDER BY epoch').fetchall()
        fv = c.execute('SELECT name, value, generation_id FROM file_versions ORDER BY name, value').fetchall()
        out = {'state': [{'short': a, 'instance_prefix': b[:8], 'last_epoch': e} for a, b, e in st],
               'generations': [{'gid': g, 'epoch': e} for g, e in gv],
               'file_versions': [{'name': n, 'value': v, 'gid': g} for n, v, g in fv]}
    finally:
        c.close()
    if anchor is None:
        out['anchor'] = {'error': 'anchor not found'}
    else:
        lines = Path(anchor).read_text().splitlines()
        ent = [l.split() for l in lines[1:-1]]
        out['anchor'] = {'magic': lines[0] if lines else '', 'end': lines[-1] if lines else '',
                         'entries': [{'instance_prefix': e[1][:8], 'epoch': int(e[4]), 'phase': e[5]} for e in ent if len(e) == 6]}
    return out


def catalog_boot(db):
    """P1.1: the process bindings and the schema version, read by THIS script from the app's catalog file (never by the app). Only
    generation ids, a 12-character boot id prefix and the validity of the boot id are kept; the database itself is not stored."""
    import sqlite3
    c = sqlite3.connect('file:%s?mode=ro' % db, uri=True)
    try:
        ver = c.execute("SELECT value FROM schema_meta WHERE key='outbound_schema_version'").fetchall()
        rows = c.execute('SELECT g.generation_id, g.state, b.boot_id FROM source_generations g LEFT JOIN generation_boot b '
                         'ON b.generation_id=g.generation_id ORDER BY g.epoch').fetchall()
        return {'schema_version': [v[0] for v in ver],
                'generations': [{'gid': gid, 'state': st, 'boot_prefix': (b or '')[:12],
                                 'boot_valid': bool(b) and re.fullmatch(r'[0-9a-f]{32}', b) is not None} for gid, st, b in rows]}
    finally:
        c.close()


def run(ver, scen):
    """Emulator. Not started in E-E0."""
    W, ev, ts = scenario_env(ver, scen, 'emu')
    lock = open('/tmp/harmony-sync-live.lock', 'w')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    hap = proj(ver) / 'entry/build/default/outputs/default/entry-default-signed.hap'
    result = {'start': ts, 'version': ver, 'scenario': scen, 'mode': 'emulator (scratch bundle, labRun)', 'built': (W / 'ee-built.txt').read_text(),
              'hap_sha256': hashlib.sha256(hap.read_bytes()).hexdigest(), 'core_inputs_sha256': hashlib.sha256((W / 'ee-inputs.json').read_bytes()).hexdigest(),
              'plans': {p.name: p.read_text() for p in plans(scen)}, 'launches': []}
    state = {'n': 0, 'killed': False}

    def kill_cb(cur):
        if scen in ('ee4b', 'ee4b-core') and state['n'] == 1 and not state['killed']:
            tmp = [al for n, (_, _, al) in cur.items() if n.startswith('.syncthing.')]
            if tmp and max(tmp) >= KILL_AT_TMP_BYTES:
                state['killed'] = True; state['kill_ms'] = T.now_ms(); state['kill_tmp'] = max(tmp)
                hd('shell', 'aa force-stop ' + BUNDLE)
    st, stlog, evs, watch, relay, syn = common_start(W, ev, scen, kill_cb)
    before = None
    try:
        result['foreign_bundles_before'] = T.foreign()
        hd('uninstall', BUNDLE)
        i = hd('install', '-r', str(hap)); (ev / 'install.txt').write_text(i.stdout + i.stderr)
        assert 'success' in (i.stdout + i.stderr).lower(), i.stdout + i.stderr
        before = faults()
        for n in range(1, LAUNCHES[scen] + 1):
            state['n'] = n
            hd('shell', 'aa force-stop ' + BUNDLE); time.sleep(1)
            sup = T.Supervisor(ev, 'run%d' % n, '%s/ee-journal/journal-%d.txt' % (SANDBOX, n), CAP_S[scen], r'DONE run=%d' % n, TAG)
            t0 = T.now_ms()
            s = hd('shell', 'aa start -a EntryAbility -b ' + BUNDLE); (ev / ('start%d.txt' % n)).write_text(s.stdout + s.stderr)
            sup.start()
            while sup.is_alive():
                if state['killed'] and n == 1:
                    sup.stop_req = True
                time.sleep(0.5)
            hl = hd('shell', 'hilog -x | grep "%s: "' % TAG, timeout=60).stdout.splitlines()
            idx = [k for k, l in enumerate(hl) if ('START run=%d' % n) in l]
            hl = hl[idx[-1]:] if idx else hl
            (ev / ('hilog-run%d.txt' % n)).write_text('\n'.join(l for l in hl if 'HDC_LOG' not in l) + '\n')
            hd('file', 'recv', '%s/ee-journal/journal-%d.txt' % (SANDBOX, n), str(ev / ('journal-run%d.txt' % n)))
            result['launches'].append({'n': n, 'host_start_ms': t0, 'ended': sup.ended, 'done': sup.done, 'silences': sup.silences,
                                       'killed': state['killed'] if n == 1 else False, 'kill_ms': state.get('kill_ms') if n == 1 else None,
                                       'kill_tmp_bytes': state.get('kill_tmp') if n == 1 else None})
            wait_quiet(watch, 4, 30)
            if scen == 'p2-restart':
                result['launches'][-1]['peer_after'] = peer_snapshot(W, sorted(plan_files(scen)[0]))
        # the app's own copies of the sources (pulled by the host and hashed HERE)
        src = ev / 'sources-from-device'; src.mkdir()
        for name in sorted(plan_files(scen)[0]):
            hd('file', 'recv', '%s/ee/sources/%s' % (SANDBOX, name), str(src / name))
        result['sources_from_device'] = {x.name: hashlib.sha256(x.read_bytes()).hexdigest() for x in src.iterdir()}
        for x in src.iterdir():
            x.unlink()
        src.rmdir()
        if scen in ('ee4b-core', 'p2-restart'):
            # P1.1: the catalog file of the app (with its WAL) is pulled into a temporary directory OUTSIDE the evidence, read, and deleted
            found = [l.strip() for l in hd('shell', 'find /data/app/el2/100/database/%s -name "%s*"' % (BUNDLE, EE_CATALOG)).stdout.splitlines()
                     if l.strip().startswith('/')]
            tmpd = Path(os.environ.get('H017_SCRATCH', '/tmp')) / ('ee-catalog-' + ts)
            tmpd.mkdir(parents=True, exist_ok=True)
            try:
                for f in found:
                    hd('file', 'recv', f, str(tmpd / Path(f).name))
                result['catalog_files_found'] = [Path(f).name for f in found]
                result['catalog_boot'] = catalog_boot(tmpd / EE_CATALOG) if (tmpd / EE_CATALOG).exists() else {'error': 'catalog not pulled'}
                if scen == 'p2-restart':
                    anc = tmpd / (EE_CATALOG + '.version-anchor')
                    hd('file', 'recv', '%s/%s.version-anchor' % (SANDBOX, EE_CATALOG), str(anc))
                    result['catalog_versions'] = (catalog_versions(tmpd / EE_CATALOG, anc if anc.exists() else None)
                                                  if (tmpd / EE_CATALOG).exists() else {'error': 'catalog not pulled'})
            finally:
                shutil.rmtree(tmpd, ignore_errors=True)
    finally:
        hd('shell', 'aa force-stop ' + BUNDLE)
        result['new_crash_logs'] = pull_faults(ev, before if before is not None else faults())
        (ev / 'uninstall.txt').write_text(hd('uninstall', BUNDLE).stdout)
        result['foreign_bundles_after'] = T.foreign()
        common_stop(W, ev, scen, result, st, stlog, evs, watch, relay, syn)


# ------------------------------------------------------------------------------------------------------------------------- analysis

def journal(ev, n):
    p = ev / ('journal-run%d.txt' % n)
    return p.read_text(errors='replace').splitlines() if p.exists() else []


def kv(line):
    return dict(t.split('=', 1) for t in line.split() if '=' in t)


def faults():
    """jscrash, cppcrash AND appfreeze logs of the lab bundle. run_t1.crashes() sees only the first two: E-E4 run
    ee4a-emu-1.27.2-20261210T161234 was killed by THREAD_BLOCK_6S (appfreeze) and its no_crash check passed wrongly."""
    return set(re.findall(r'(?:js|cpp)crash-%s\S*\.log|appfreeze-%s\S*\.log' % (BUNDLE, BUNDLE),
                          hd('shell', 'ls /data/log/faultlog/faultlogger').stdout))


def pull_faults(ev, before):
    """Keeps only the header of each new fault log (up to the main handler dump / HiLog part): no raw system log in the evidence."""
    new = sorted(faults() - before)
    for nme in new:
        tmp = ev / ('.' + nme)
        hd('file', 'recv', '/data/log/faultlog/faultlogger/' + nme, str(tmp))
        if tmp.exists():
            head = tmp.read_text(errors='replace').split('\nHiLog:')[0].split('\nMain handler dump start')[0]
            (ev / (nme + '.head.txt')).write_text(head[:20000]); tmp.unlink()
    return new


def records(lines, kind):
    return [kv(l) for l in lines if re.search(r'(^| )%s ' % kind, l)]


def analyze(ev):
    ev = Path(ev)
    r = json.loads((ev / 'result.json').read_text())
    scen = r['scenario']
    files, gens = plan_files(scen)
    peer = r['peer']
    j = {}
    measured = {}

    def put(k, observed, ok):
        j[k] = {'observed': observed, 'pass': bool(ok)}

    expected = {n: synth_sha256(seed, size) for n, (seed, size) in files.items()}
    J1 = journal(ev, 1)
    ses = records(J1, 'SESSION'); gen = records(J1, 'GEN') + (records(journal(ev, 2), 'GEN') if scen in ('ee4b-core', 'p2-restart') else [])
    put('no_crash_or_freeze', r.get('new_crash_logs', []), not r.get('new_crash_logs'))
    partial = scen in ('ee4a-hard', 'ee4b', 'ee4b-core', 'ee5', 'ee5-slow')        # an unfinished pull may legitimately leave Syncthing's temporary file
    put('no_conflict_left' if partial else 'no_tmp_or_conflict_left', {'tmp': peer['tmp_left'], 'conflicts': peer['conflicts']},
        not peer['conflicts'] and (partial or not peer['tmp_left']))
    if 'sources_from_device' in r:
        put('device_sources_equal_host_synthesis', r['sources_from_device'],
            all(r['sources_from_device'].get(n) == h for n, h in expected.items() if scen != 'ee5'))
    gen_sha_ok = all(any((n + ':' + str(size) + ':') in g.get('files', '') and h in g.get('files', '') for g in gen)
                     for n, (seed, size) in files.items() for h in [expected[n]]) if gen else False
    if scen != 'ee4b' or J1:
        put('journal_gen_sha_equals_host', [g.get('files') for g in gen], gen_sha_ok)
    short = peer['short_text_expected']

    def final_ok(names):
        return all(peer['files'].get(n, {}).get('sha256') == expected[n] for n in names)

    def version_of(n):
        d = peer['db_file'].get(n) or {}
        return ((d.get('global') or {}).get('version')) or ((d.get('local') or {}).get('version'))

    if scen in ('ee1', 'ee2', 'ee3', 'ee4a'):
        put('every_session_released', [s.get('released') for s in ses], ses and all(s.get('released') == '1' for s in ses))
        put('peer_files_equal_host_sha256', {n: peer['files'].get(n, {}).get('sha256') for n in files}, final_ok(files))
    if scen in ('ee1', 'ee2'):
        put('sessions_served', [(s.get('outcome'), s.get('code'), s.get('served')) for s in ses],
            ses and all(s.get('outcome') == 'served' and int(s.get('served', '0')) > 0 for s in ses))
        put('syncthing_version_is_our_short_id_epoch', {n: version_of(n) for n in files},
            all(version_of(n) and any(v.startswith(short + ':') for v in version_of(n)) for n in files))
    if scen == 'ee2':
        # E-E2 (mentor 10. 12.): real block sizes, independent hashes, hash pass times, native write lengths, pendingNativeOps, release.
        plan_bs = {}
        for line in (HERE / 'plans' / 'ee2' / 'plan-1.txt').read_text().splitlines():
            t = line.split()
            if t and t[0] == 'gen':
                bs = int(next(x for x in t if x.startswith('bs='))[3:])
                for spec in t[3:]:
                    if ':' in spec and not spec.startswith('bs='):
                        plan_bs[spec.split(':')[0]] = bs
        hashes = {h['name']: h for h in records(J1, 'HASH')}

        def host_blocks(n):
            seed, size = files[n]; B = plan_bs[n]
            data = synth_bytes(seed, size)
            return B, size, [min(B, size - o) for o in range(0, size, B)], data

        sizes_ok, bh_ok, nb_ok, obs_sizes, obs_bh = True, True, True, {}, {}
        for n in files:
            B, size, want_sizes, data = host_blocks(n)
            got = [int(x) for x in hashes.get(n, {}).get('sizes', '').split(',') if x]
            obs_sizes[n] = {'B': B, 'device': got, 'host': want_sizes}
            sizes_ok = sizes_ok and got == want_sizes
            # Syncthing's own blocksHash over the blocks it stored, SHA-256 of the concatenated block SHA-256s. 1.27.2 appends each block's
            # weak hash (uint32 big-endian, 0 here); 2.1.2 does not. Found empirically first (the first ee2-emu 2.1.2 analysis failed on the
            # 1.x formula), then confirmed in the source (weak hash removed in Syncthing 2.0):
            #   v1.27.2 https://github.com/syncthing/syncthing/blob/683b48182c08095bb396b810d0cbe40f8bccd348/lib/protocol/bep_extensions.go#L501-L508
            #   v2.1.2  https://github.com/syncthing/syncthing/blob/44cbfcad56db30ccccdbbab40124fc498ee354db/lib/protocol/bep_fileinfo.go#L653-L659
            weak = b'\0\0\0\0' if r['version'].startswith('1.') else b''
            h = hashlib.sha256()
            for o in range(0, size, B):
                h.update(hashlib.sha256(data[o:o + B]).digest()); h.update(weak)
            g = (peer['db_file'].get(n) or {}).get('global') or {}
            got_bh = base64.b64decode(g.get('blocksHash') or '') if g.get('blocksHash') else b''
            obs_bh[n] = {'numBlocks': g.get('numBlocks'), 'blocksHash_matches_host_for_B': got_bh == h.digest()}
            bh_ok = bh_ok and got_bh == h.digest()
            nb_ok = nb_ok and g.get('numBlocks') == len(want_sizes)
        put('device_block_sizes_equal_plan', obs_sizes, sizes_ok)
        put('syncthing_num_blocks_equal_host', {n: obs_bh[n]['numBlocks'] for n in files}, nb_ok)
        put('syncthing_blocks_hash_equals_host_for_planned_B', obs_bh, bh_ok)
        put('every_session_pending_native_zero', [s.get('pendingNative') for s in ses], ses and all(s.get('pendingNative') == '0' for s in ses))
        wr = records(J1, 'WRITES')
        put('native_writes_all_settled', [(w.get('label'), w.get('writes'), w.get('failed'), w.get('unsettled')) for w in wr],
            len(wr) == len(ses) == 4 and all(w.get('failed') == '0' and w.get('unsettled') == '0' for w in wr))
        # each block Response is one native write of at least the block (except the 777 B tail): >= 3 writes of >= B bytes per session
        big_ok = True
        for w in wr:
            n = next(k for k in files if hashes.get(k, {}).get('label') == w.get('label'))
            B = plan_bs[n]
            bigs = [int(x.split(':')[0]) for x in w.get('big', '-').split(',') if x != '-']
            big_ok = big_ok and len([x for x in bigs if x >= B]) >= 3
        put('block_responses_written_whole', {w.get('label'): w.get('big') for w in wr}, wr and big_ok)
        measured['ee2'] = {'hash_ms': {n: hashes.get(n, {}).get('hashMs') for n in files},
                          'stage_ms': {x.get('name'): x.get('stageMs') for x in records(J1, 'STAGE')},
                          'writes': {w.get('label'): {'count': w.get('writes'), 'bytes': w.get('bytes'), 'maxMs': w.get('maxMs'), 'big': w.get('big')} for w in wr}}
    if scen == 'ee3':
        s = ses
        put('four_sessions', len(s), len(s) == 4)
        if len(s) == 4:
            put('s1_served_blocks', s[0].get('served'), int(s[0]['served']) > 0)
            put('s2_reconnect_same_generation_nothing_served', s[1].get('served'), s[1].get('served') == '0')
            put('s3_new_generation_changed_file_only', s[2].get('served'), int(s[2]['served']) > 0)
            put('s4_same_content_new_generation_nothing_served', s[3].get('served'), s[3].get('served') == '0')
        put('index_ids_distinct_per_generation', [g.get('indexId') for g in gen], len({g.get('indexId') for g in gen}) == len(gen) == 3)
        # 1.27.2: 'has a new index ID (0x...)'; 2.1.2 (structured log): 'Peer has a new index ID (... indexid=0x...)'
        ids = re.findall(r'has a new index ID (?:\(0x|\(.*?indexid=0x)([0-9A-Fa-f]+)', (ev / 'syncthing-filtered.txt').read_text())
        ours = ['%016X' % int(g['indexId']) for g in gen]
        put('syncthing_logged_exactly_our_three_index_ids', {'syncthing': ids, 'journal_hex': ours}, [i.upper() for i in ids] == ours)
        put('a_version_2_b_version_1', {'a.bin': version_of('a.bin'), 'b.bin': version_of('b.bin')},
            version_of('a.bin') == [short + ':2'] and version_of('b.bin') == [short + ':1'])
        # E-E3 (mentor 10. 12.): sequence reset, the same Index on reconnect, versions in our manifests, exact number of blocks requested
        starts = records(J1, 'SERVE_START')
        put('reconnect_serves_the_same_index', [(x.get('label'), x.get('indexId'), x.get('manifest', '')[:16]) for x in starts],
            len(starts) == 4 and starts[0].get('indexId') == starts[1].get('indexId') and starts[0].get('manifest') == starts[1].get('manifest')
            and len({starts[0].get('indexId'), starts[2].get('indexId'), starts[3].get('indexId')}) == 3)
        seqs = [g.get('seq', '') for g in gen]
        put('sequences_restart_at_1_in_every_generation', seqs,
            len(seqs) == 3 and all(sorted(int(x.split(':')[1]) for x in q.split(',')) == list(range(1, len(q.split(',')) + 1)) for q in seqs))
        vers = [{f.split(':')[0]: f.split(':v=')[1] for f in (g.get('files') or '').split(';') if ':v=' in f} for g in gen]
        put('manifest_versions_g1_g2_g3', vers, len(vers) == 3 and
            [v.get('a.bin', '').endswith('value:1}]') for v in vers] == [True, False, False] and
            vers[1].get('a.bin', '').endswith('value:2}]') and vers[2].get('a.bin') == vers[1].get('a.bin') and
            vers[0].get('b.bin') == vers[1].get('b.bin') == vers[2].get('b.bin'))

        # expected requests, from the host's own block hashes: Syncthing asks only for blocks it does not hold in any local file
        def block_hashes(seed, size, B=131072):
            d = synth_bytes(seed, size)
            return [hashlib.sha256(d[o:o + B]).digest() for o in range(0, size, B)]
        held, content, want = set(), {}, []
        order = [gens[0], gens[0], gens[1], gens[2]]
        for g in order:
            need = set()
            for name, spec in g['files'].items():
                if content.get(name) != spec:
                    need |= {h for h in block_hashes(*spec) if h not in held}
            want.append(len(need))
            for name, spec in g['files'].items():
                content[name] = spec; held |= set(block_hashes(*spec))
        got = [int(x.get('served', '-1')) for x in ses]
        put('blocks_requested_equal_host_expectation', {'responder_served': got, 'host_expected': want}, got == want)
        # a second layer: the native writes of a session without block data carry only Hello/ClusterConfig/Index/Close
        wr = records(J1, 'WRITES')
        wb = [int(w.get('bytes', '-1')) for w in wr]
        put('native_write_bytes_match_requests', {'write_bytes': wb, 'served_bytes': [int(x.get('bytes', '-1')) for x in ses]},
            len(wb) == 4 and all((wb[i] - int(ses[i]['bytes'])) < 16384 and wb[i] >= int(ses[i]['bytes']) for i in range(4))
            and wb[1] < 16384 and wb[3] < 16384)
    if scen == 'ee4a':
        put('two_sessions', [(x.get('outcome'), x.get('code'), x.get('served')) for x in ses], len(ses) == 2)
        if len(ses) == 2:
            put('first_session_not_served_after_cut', (ses[0].get('outcome'), ses[0].get('code')), ses[0].get('outcome') != 'served')
            put('second_session_served', (ses[1].get('outcome'), ses[1].get('code')), ses[1].get('outcome') == 'served')
        rl = r.get('relay', [])
        first = rl[0] if rl else {}
        put('relay_cut_first_connection_mid_transfer', {k: first.get(k) for k in ('cut', 'up_at_cut', 'peer_folder_at_cut')},
            first.get('cut') and any(n.startswith('.syncthing.') and 0 < v['alloc'] < v['size'] for n, v in (first.get('peer_folder_at_cut') or {}).items()))
        put('relay_second_connection_untouched', [x.get('cut') for x in rl[1:]], len(rl) >= 2 and not any(x.get('cut') for x in rl[1:]))
        put('relay_cut_after_upward_quiet', {k: first.get(k) for k in ('cut_reason', 'quiet_ms_before_cut', 'down_held')}, first.get('cut_reason') == 'quiet')
        # E-E4 A (mentor 10. 12.): the cut fell BETWEEN writes: no native write was rejected or left unsettled, the session is not uncertain
        wr = records(J1, 'WRITES'); w1 = wr[0] if wr else {}; s1 = ses[0] if ses else {}
        put('cut_between_writes', {'writes': {k: w1.get(k) for k in ('writes', 'failed', 'unsettled', 'events')},
                                   'session': {k: s1.get(k) for k in ('outcome', 'code', 'unsettledWrites', 'released', 'restart')}},
            bool(w1) and w1.get('failed') == '0' and w1.get('unsettled') == '0' and s1.get('unsettledWrites') == '0'
            and s1.get('outcome') not in ('uncertain', 'served') and s1.get('released') == '1' and s1.get('restart') == '0')
        total = -(-files['big.bin'][1] // 131072)
        got = [int(x.get('served', '0')) for x in ses]
        put('second_session_supplied_the_rest', {'served': got, 'blocks_in_file': total, 'served_twice': sum(got) - total if len(got) == 2 else None},
            len(got) == 2 and 0 < got[0] < total and 0 < got[1] < total and sum(got) >= total)
    if scen == 'ee4a-hard':
        # PeerLink contract: a write that is rejected or not settled when the transport closes is UNCERTAIN; then nothing reconnects in
        # this process (fail-closed). If the cut happened to land between writes, the safe path (released, reconnect, complete) is allowed.
        rl = r.get('relay', []); first = rl[0] if rl else {}
        put('relay_cut_first_connection_mid_flow', {k: first.get(k) for k in ('cut', 'cut_reason', 'up_at_cut', 'peer_folder_at_cut')},
            first.get('cut') and first.get('cut_reason') in ('threshold', 'stall'))
        s1 = ses[0] if ses else {}
        if s1.get('released') == '0':
            put('uncertain_session_quarantined_no_reconnect', {'s1': (s1.get('outcome'), s1.get('code'), s1.get('restart')), 'sessions': len(ses),
                'quarantine': len(records(J1, 'QUARANTINE')), 'relay_connections': len(rl)},
                s1.get('restart') == '1' and len(ses) == 1 and len(records(J1, 'QUARANTINE')) == 1 and len(rl) == 1)
        else:
            put('released_session_reconnected_and_completed', [(x.get('outcome'), x.get('code')) for x in ses],
                len(ses) == 2 and ses[1].get('outcome') == 'served' and final_ok(files))
        put('peer_has_no_wrong_final_file', {n: peer['files'].get(n) for n in files},
            all(n not in peer['files'] or peer['files'][n]['sha256'] == expected[n] for n in files))
        # E-E4 A-hard (mentor 10. 12.): the cut fell DURING a native write (rejected or never settled), the first cause stays
        # LINK_UNCERTAIN although the close was later confirmed, and no further connection is made
        wr = records(J1, 'WRITES'); w1 = wr[0] if wr else {}
        put('cut_during_native_write', {'writes': {k: w1.get(k) for k in ('writes', 'failed', 'unsettled', 'events')},
                                        'responder_unsettledWrites': s1.get('unsettledWrites')},
            bool(w1) and (w1.get('failed', '0') != '0' or w1.get('unsettled', '0') != '0' or s1.get('unsettledWrites', '0') != '0'))
        put('first_cause_kept', {k: s1.get(k) for k in ('outcome', 'code', 'close', 'late', 'lateNative')},
            s1.get('outcome') == 'uncertain' and s1.get('code') == 'LINK_UNCERTAIN')
        put('no_further_connection', {'sessions': len(ses), 'relay_connections': len(rl), 'serve_starts': len(records(J1, 'SERVE_START'))},
            len(ses) == 1 and len(rl) == 1 and len(records(J1, 'SERVE_START')) == 1)
    if scen == 'ee4b':
        l1 = r['launches'][0] if r['launches'] else {}
        s1 = records(J1, 'SESSION')
        put('launch1_killed_mid_transfer', {k: l1.get(k) for k in ('killed', 'kill_tmp_bytes')}, l1.get('killed') and not s1 and
            not any(l.startswith('DONE') or ' DONE ' in l for l in J1))
        J2 = journal(ev, 2)
        rec = records(J2, 'RECOVER'); pol = [l for l in J2 if 'RESTART_POLICY' in l]
        put('launch2_recovery_ran', rec, len(rec) == 1 and rec[0].get('uncertain') == '0')
        # the catalog keeps the generation closed and verified after the kill; the refusal below is the LAB CALLER's policy (F-EE0-1),
        # not a protection of the core
        put('launch2_catalog_generation_closed_and_verified', rec, len(rec) == 1 and rec[0].get('before') == 'closed'
            and rec[0].get('after') == 'closed' and rec[0].get('verified') == '1')
        put('launch2_old_generation_refused_by_lab_caller', pol, len(pol) == 1 and 'action=refused' in pol[0] and 'network=untouched' in pol[0]
            and 'reason=NO_PERSISTED_SOURCE_IDENTITY' in pol[0])
        put('launch2_no_session', records(J2, 'SESSION'), not records(J2, 'SESSION'))
        put('peer_has_no_wrong_final_file', {n: peer['files'].get(n) for n in files},
            all(n not in peer['files'] or peer['files'][n]['sha256'] == expected[n] for n in files))
    if scen == 'p2-restart':
        # P2: production versions across a process restart, against the real Syncthing. Expected values come from the plan (host side).
        J2 = journal(ev, 2)
        s1, s2 = records(J1, 'SESSION'), records(J2, 'SESSION')
        put('two_launches_one_session_each_served', [(x.get('outcome'), x.get('code'), x.get('served')) for x in s1 + s2],
            len(s1) == 1 and len(s2) == 1 and s1[0].get('outcome') == 'served' and s2[0].get('outcome') == 'served')
        put('every_session_released', [x.get('released') for x in s1 + s2], (s1 + s2) and all(x.get('released') == '1' for x in s1 + s2))
        b1, b2 = records(J1, 'BOOT'), records(J2, 'BOOT')
        put('restart_between_generations_new_boot_id', [x.get('prefix') for x in b1 + b2],
            len(b1) == 1 and len(b2) == 1 and b1[0].get('prefix') and b1[0].get('prefix') != b2[0].get('prefix'))
        v1 = {x.get('name'): (x.get('value'), x.get('reused')) for x in records(J1, 'VERSION')}
        v2 = {x.get('name'): (x.get('value'), x.get('reused')) for x in records(J2, 'VERSION')}
        put('core_versions_launch1_a1_b1_new', v1, v1 == {'a.bin': ('1', '0'), 'b.bin': ('1', '0')})
        put('core_versions_launch2_a1_reused_b2_new', v2, v2 == {'a.bin': ('1', '1'), 'b.bin': ('2', '0')})
        kept = [x.get('name') for x in records(J2, 'SOURCE_KEPT')]
        put('lab_kept_unchanged_source_on_disk', kept, kept == ['a.bin'])
        L = r.get('launches', [])
        pa = [l.get('peer_after') or {} for l in L]
        put('syncthing_versions_after_launch1', {n: (pa[0].get(n) or {}).get('version') for n in files} if pa else None,
            len(pa) == 2 and (pa[0].get('a.bin') or {}).get('version') == [short + ':1'] and (pa[0].get('b.bin') or {}).get('version') == [short + ':1'])
        put('syncthing_versions_after_launch2', {n: (pa[1].get(n) or {}).get('version') for n in files} if len(pa) == 2 else None,
            len(pa) == 2 and (pa[1].get('a.bin') or {}).get('version') == [short + ':1'] and (pa[1].get('b.bin') or {}).get('version') == [short + ':2'])
        _, gens = plan_files(scen)
        first = {n: synth_sha256(seed, size) for n, (seed, size) in gens[0]['files'].items()}
        put('syncthing_sha256_after_launch1_equals_host', {n: (pa[0].get(n) or {}).get('sha256') for n in first} if pa else None,
            len(pa) == 2 and all((pa[0].get(n) or {}).get('sha256') == h for n, h in first.items()))
        put('peer_files_equal_host_sha256', {n: peer['files'].get(n, {}).get('sha256') for n in files}, final_ok(files))
        a1, a2 = (pa[0].get('a.bin') or {}) if pa else {}, (pa[1].get('a.bin') or {}) if len(pa) == 2 else {}
        put('unchanged_a_not_pulled_again_same_inode_mtime', {'after1': [a1.get('ino'), a1.get('mtime_ns')], 'after2': [a2.get('ino'), a2.get('mtime_ns')]},
            bool(a1) and a1.get('ino') == a2.get('ino') and a1.get('mtime_ns') == a2.get('mtime_ns') and a1.get('sha256') == a2.get('sha256'))

        def block_hashes(seed, size, B=131072):
            d = synth_bytes(seed, size)
            return [hashlib.sha256(d[o:o + B]).digest() for o in range(0, size, B)]
        held, content, want = set(), {}, []
        for g in gens:
            need = set()
            for name, spec in g['files'].items():
                if content.get(name) != spec:
                    need |= {h for h in block_hashes(*spec) if h not in held}
            want.append(len(need))
            for name, spec in g['files'].items():
                content[name] = spec; held |= set(block_hashes(*spec))
        got = [int(x.get('served', '-1')) for x in s1 + s2]
        a_blocks = len(block_hashes(*gens[1]['files']['a.bin']))
        put('blocks_requested_equal_host_expectation', {'responder_served': got, 'host_expected': want, 'a_blocks': a_blocks},
            got == want and want[1] < a_blocks + len(block_hashes(*gens[1]['files']['b.bin'])))
        cv = r.get('catalog_versions') or {}
        st = cv.get('state') or []
        # the catalog stores the BEP short ID as an exact decimal; Syncthing shows it as 7 base32 characters of the same 8 bytes
        dec_ok = len(st) == 1 and re.fullmatch(r'[0-9]{1,20}', str(st[0].get('short', ''))) is not None and \
            base64.b32encode(int(st[0]['short']).to_bytes(8, 'big')).decode()[:7] == short
        put('catalog_version_state_epoch_2', st, dec_ok and st[0].get('last_epoch') == 2)
        put('catalog_file_versions_a1_b1_b2', [(x['name'], x['value']) for x in cv.get('file_versions', [])],
            [(x['name'], x['value']) for x in cv.get('file_versions', [])] == [('a.bin', 1), ('b.bin', 1), ('b.bin', 2)])
        anc = (cv.get('anchor') or {}).get('entries') or []
        put('anchor_committed_epoch_2_same_instance', anc,
            len(anc) == 1 and anc[0].get('epoch') == 2 and anc[0].get('phase') == 'committed' and st and anc[0].get('instance_prefix') == st[0].get('instance_prefix'))
        cb = r.get('catalog_boot') or {}
        put('catalog_schema_3', cb.get('schema_version'), cb.get('schema_version') == ['3'])
    if scen == 'ee4b-core':
        # P1.1 (mentor 10. 12.): E-E4 B WITHOUT the lab caller's guard. Launch 2 hands the generation launch 1 kept (descriptors + manifest
        # input, gen keep=1) to the Responder against the real Syncthing; only the core (generation bound to the process) may refuse it.
        l1 = r['launches'][0] if r['launches'] else {}
        s1 = records(J1, 'SESSION')
        put('launch1_killed_mid_transfer', {k: l1.get(k) for k in ('killed', 'kill_tmp_bytes')}, l1.get('killed') and not s1 and
            not any(l.startswith('DONE') or ' DONE ' in l for l in J1))
        J2 = journal(ev, 2)
        b1 = records(J1, 'BOOT'); b2 = records(J2, 'BOOT')
        put('native_boot_id_one_per_process', {'launch1': b1, 'launch2': b2},
            len(b1) == 1 and len(b2) >= 1 and all(b.get('valid') == '1' for b in b1 + b2)
            and len({b.get('prefix') for b in b2}) == 1 and b1[0].get('prefix') != b2[0].get('prefix'))
        g1 = [g for g in records(J1, 'GEN') if g.get('label') == 'g1']
        kw = records(J1, 'KEPT_WRITE'); kl = records(J2, 'KEPT_LOAD')
        put('launch1_generation_kept_before_serving', kw, len(kw) == 1 and kw[0].get('gid') == (g1[0].get('gid') if g1 else None))
        rec = records(J2, 'RECOVER'); pol = [l for l in J2 if 'RESTART_POLICY' in l]
        put('launch2_recovery_ran', rec, len(rec) == 1 and rec[0].get('uncertain') == '0')
        put('launch2_catalog_generation_closed_and_verified', rec, len(rec) == 1 and rec[0].get('before') == 'closed'
            and rec[0].get('after') == 'closed' and rec[0].get('verified') == '1')
        put('launch2_no_lab_guard', pol, len(pol) == 1 and 'action=none' in pol[0] and 'lab_guard=off' in pol[0])
        put('launch2_handed_the_published_generation', {'kept': kl, 'published': [{k: g.get(k) for k in ('gid', 'manifest', 'indexId')} for g in g1]},
            len(kl) == 1 and bool(g1) and kl[0].get('manifest') == g1[0].get('manifest') and kl[0].get('gid') == g1[0].get('gid'))
        s2 = records(J2, 'SESSION'); w2 = records(J2, 'WRITES')
        old = [x for x in s2 if x.get('label') == 'g1']; new = [x for x in s2 if x.get('label') == 'g2']
        wold = [x for x in w2 if x.get('label') == 'g1']
        put('launch2_old_generation_refused_by_core', [{k: x.get(k) for k in ('outcome', 'code', 'indexSent', 'served', 'bytes', 'released', 'restart')} for x in old],
            len(old) == 1 and old[0].get('outcome') == 'refused' and old[0].get('code') == 'BUDGET_GENERATION_STALE'
            and old[0].get('indexSent') == '0' and old[0].get('served') == '0' and old[0].get('bytes') == '0'
            and old[0].get('released') == '1' and old[0].get('restart') == '0')
        put('launch2_old_refused_before_transport_no_hello', [{k: x.get(k) for k in ('connects', 'writes', 'bytes', 'events')} for x in wold],
            len(wold) == 1 and wold[0].get('connects') == '0' and wold[0].get('writes') == '0')
        put('launch2_new_generation_served', [{k: x.get(k) for k in ('outcome', 'code', 'served', 'bytes', 'released')} for x in new],
            len(new) == 1 and new[0].get('outcome') == 'served' and int(new[0].get('served', '0')) > 0 and new[0].get('released') == '1')
        put('session_order_old_then_new', [x.get('label') for x in s2], [x.get('label') for x in s2] == ['g1', 'g2'])
        put('peer_small_equals_host', {'small.bin': peer['files'].get('small.bin', {}).get('sha256')}, final_ok(['small.bin']))
        put('peer_has_no_wrong_final_file', {n: peer['files'].get(n) for n in files},
            all(n not in peer['files'] or peer['files'][n]['sha256'] == expected[n] for n in files))
        cb = r.get('catalog_boot') or {}
        gens_cb = {g['gid']: g for g in cb.get('generations', [])}
        gid1 = g1[0].get('gid') if g1 else None
        gid2 = next((g.get('gid') for g in records(J2, 'GEN') if g.get('label') == 'g2'), None)
        put('catalog_schema_2_and_bindings_per_process', cb,
            cb.get('schema_version') in (['2'], ['3']) and gid1 in gens_cb and gid2 in gens_cb   # '3' since P2 (P1.1 evidence: '2')
            and gens_cb[gid1]['boot_valid'] and gens_cb[gid2]['boot_valid']
            and bool(b1) and bool(b2) and gens_cb[gid1]['boot_prefix'] == b1[0].get('prefix') and gens_cb[gid2]['boot_prefix'] == b2[0].get('prefix'))
        fsb = records(J2, 'FSB')
        put('launch2_fs_boundary_no_overdue', fsb, len(fsb) == 1 and fsb[0].get('overdue') == '0' and fsb[0].get('timeouts') == '0')
    if scen == 'ee5':
        # real Syncthing: g1 (R13) and g2 (staging); SYNTHETIC host peer (not Syncthing): g3 twice (unauthorized requests, size limit)
        a = ses[0] if len(ses) > 0 else {}; b = ses[1] if len(ses) > 1 else {}
        c = ses[2] if len(ses) > 2 else {}; d = ses[3] if len(ses) > 3 else {}
        put('four_sessions_in_plan_order', [(x.get('label'), x.get('outcome'), x.get('code')) for x in ses],
            [x.get('label') for x in ses] == ['g1', 'g2', 'g3', 'g3'])
        put('r13_source_change_generation_refused', {k: a.get(k) for k in ('outcome', 'code', 'genInvalid', 'stagingMarked', 'restart', 'hook', 'hookHeld', 'served')},
            a.get('code') == 'GENERATION_INVALID' and a.get('stagingMarked') == '0' and a.get('restart') == '0' and a.get('hook') == 'source_appended'
            and a.get('served') == '0')
        put('staging_corruption_invalidated_block_refused', {k: b.get(k) for k in ('outcome', 'code', 'stagingMarked', 'restart', 'hook', 'hookHeld', 'served', 'bytes')},
            b.get('code') == 'GENERATION_INVALID' and b.get('stagingMarked') == '1' and b.get('restart') == '0' and b.get('hook') == 'staging_byte_flipped')
        put('peer_never_wrote_a_or_one', {n: peer['files'].get(n) for n in ('a.bin', 'one.bin')},
            'a.bin' not in peer['files'] and 'one.bin' not in peer['files'])
        put('synthetic_unauthorized_refused', {k: c.get(k) for k in ('outcome', 'code', 'invalid', 'errResp', 'served', 'released')},
            c.get('code') == 'INVALID_REQUESTS' and c.get('served') == '1' and c.get('released') == '1')
        syn = [json.loads(l) for l in (ev / 'synthetic-peer.jsonl').read_text().splitlines()] if (ev / 'synthetic-peer.jsonl').exists() else []
        end1 = [o for o in syn if o.get('ev') == 'session_end' and o.get('conn') == 1]
        end2 = [o for o in syn if o.get('ev') == 'session_end' and o.get('conn') == 2]
        put('synthetic_peer_saw_errors_without_data', end1[-1]['badResults'] if end1 else None,
            bool(end1) and end1[-1]['badResults'][0].get('ok') and all(x['code'] != 0 and x['len'] == 0 for x in end1[-1]['badResults'][1:] if x['code'] != 'no-response'))
        # the E-E0 contract (test_ee_lab ee5-unauthorized): a request over the limit gets NO data and ENDS the session (LIMIT_BLOCK_SIZE),
        # it is not answered with an error Response; only the control block of that session left
        put('synthetic_size_limit_ends_session_without_data', {'responder': {k: d.get(k) for k in ('outcome', 'code', 'served', 'bytes', 'released')},
                                                               'synthetic_peer': end2[-1]['badResults'] if end2 else None},
            bool(end2) and d.get('outcome') == 'refused' and d.get('code') == 'LIMIT_BLOCK_SIZE' and d.get('served') == '1'
            and d.get('bytes') == '131072' and d.get('released') == '1'
            and not any(x.get('kind') == 'size-2MiB' and x.get('len', 0) > 0 for x in end2[-1]['badResults']))
    rl = r.get('relay', [])
    if scen == 'ee5-slow':
        s1 = ses[0] if ses else {}; wr = records(J1, 'WRITES'); w1 = wr[0] if wr else {}
        first = rl[0] if rl else {}
        put('relay_froze_then_read_again_without_reset', {k: first.get(k) for k in ('freeze_ms', 'freeze_up', 'resume_ms', 'cut', 'up', 'down')},
            bool(first.get('freeze_ms')) and bool(first.get('resume_ms')) and not first.get('cut'))
        put('one_connection_only', len(rl), len(rl) == 1)
        dec = int(w1.get('decidedAt', '-1')); old = int(w1.get('oldestUnsettledAtDecision', '-1'))
        put('write_deadline_really_passed', {k: w1.get(k) for k in ('unsettledAtDecision', 'oldestUnsettledAtDecision', 'decidedAt')},
            w1.get('unsettledAtDecision', '0') != '0' and old >= 0 and dec - old >= 5000)
        put('session_uncertain_quarantined', {k: s1.get(k) for k in ('outcome', 'code', 'restart', 'released', 'close', 'unsettledWrites', 'late', 'lateNative')},
            s1.get('outcome') == 'uncertain' and s1.get('restart') == '1' and s1.get('released') == '0' and len(records(J1, 'QUARANTINE')) == 1)
        put('late_completion_after_decision', {k: w1.get(k) for k in ('settledAfterDecision', 'events')},
            int(w1.get('settledAfterDecision', '0')) >= 1)
        put('no_write_started_after_decision', {k: w1.get(k) for k in ('sendsAfterDecision', 'lastSendStart', 'decidedAt')},
            w1.get('sendsAfterDecision') == '0' and w1.get('lastSendStart', '-') != '-' and int(w1['lastSendStart']) <= dec)
        put('peer_has_no_wrong_final_file', {n: peer['files'].get(n) for n in files},
            all(n not in peer['files'] or peer['files'][n]['sha256'] == expected[n] for n in files))
    if scen in ('ee5-third', 'ee5-enc'):
        s1 = ses[0] if ses else {}; wr = records(J1, 'WRITES'); w1 = wr[0] if wr else {}
        # R16: like E5 (RESULT-LIVE-EMULATOR) Syncthing itself ends the session for an encrypted folder; our check of its ClusterConfig
        # may refuse first by the folder identity check or by the encryption check: either is a refusal before the Index (reported which)
        want = ('PEER_IDENTITY',) if scen == 'ee5-third' else ('PEER_IDENTITY', 'PEER_UNSUPPORTED_ENCRYPTED')
        if scen == 'ee5-third':
            put('peer_folder_shared_with_a_third_device', {'third': r.get('third_device'), 'folder_devices': r.get('peer_folder_devices')},
                bool(r.get('third_device')) and r.get('third_device') in (r.get('peer_folder_devices') or []) and len(r.get('peer_folder_devices') or []) == 3)
        else:
            put('peer_folder_encrypted', r.get('peer_folder_config'), (r.get('peer_folder_config') or {}).get('type') == 'receiveencrypted')
            stl = (ev / 'syncthing-filtered.txt').read_text() if (ev / 'syncthing-filtered.txt').exists() else ''
            # a post-run extraction from Syncthing's full log (lines about encryption only), when the run's filter missed them
            if (ev / 'post-run-syncthing-encryption-lines.txt').exists():
                stl += '\n' + (ev / 'post-run-syncthing-encryption-lines.txt').read_text()
            hit = [l[-160:] for l in stl.splitlines() if re.search(r'plain data|encrypt', l, re.I) and 'initial scan' not in l]
            put('syncthing_itself_refused_plain_exchange', hit[:3], bool(hit))
        put('refused_before_index_without_data', {k: s1.get(k) for k in ('outcome', 'code', 'indexSent', 'served', 'bytes', 'released', 'restart')},
            s1.get('outcome') == 'refused' and s1.get('code') in want and s1.get('indexSent') == '0' and s1.get('served') == '0' and s1.get('released') == '1')
        put('one_connection_no_retry', {'relay_connections': len(rl), 'sessions': len(ses), 'connects': w1.get('connects')},
            len(rl) == 1 and len(ses) == 1 and w1.get('connects') == '1')
        # Hello and ClusterConfig (and at most a Close): no Index, no block data
        put('only_handshake_messages_written', {k: w1.get(k) for k in ('writes', 'bytes', 'big')},
            0 < int(w1.get('writes', '0')) <= 3 and int(w1.get('bytes', '999999')) < 4096 and w1.get('big') == '-')
        put('peer_folder_has_no_file', sorted(peer['files']), not peer['files'])
    if scen == 'ee5-pin':
        wr = records(J1, 'WRITES')
        want = [('pin-wrong', 'failed', 'OPEN_PIN_MISMATCH', '1'), ('pin-corrupt', 'failed', 'OPEN_CONFIG_INVALID', '0'),
                ('pin-missing', 'failed', 'OPEN_CONFIG_INVALID', '0'), ('identity-missing', 'refused', 'CONFIG_INVALID', '0'),
                ('identity-corrupt', 'refused', 'CONFIG_INVALID', '0')]
        starts = records(J1, 'SERVE_START')
        put('six_sessions', [(x.get('fault'), y.get('outcome'), y.get('code')) for x, y in zip(starts, ses)], len(ses) == 6 and len(wr) == 6)
        if len(ses) == 6 and len(wr) == 6:
            for i, (fault, oc, code, conn) in enumerate(want):
                put('%s_refused_before_bep' % fault.replace('-', '_'),
                    {'fault': starts[i].get('fault'), 'outcome': ses[i].get('outcome'), 'code': ses[i].get('code'), 'indexSent': ses[i].get('indexSent'),
                     'released': ses[i].get('released'), 'connects': wr[i].get('connects'), 'writes': wr[i].get('writes')},
                    starts[i].get('fault') == fault and ses[i].get('outcome') == oc and ses[i].get('code') == code and ses[i].get('indexSent') == '0'
                    and ses[i].get('released') == '1' and wr[i].get('connects') == conn and wr[i].get('writes') == '0')
            put('control_session_served', (ses[5].get('outcome'), ses[5].get('code'), ses[5].get('served')),
                ses[5].get('outcome') == 'served' and int(ses[5].get('served', '0')) > 0)
        put('relay_saw_two_connections_pin_wrong_and_control', [{k: x.get(k) for k in ('conn', 'up', 'down')} for x in rl],
            len(rl) == 2 and rl[0].get('up', 0) < 8192)
        put('peer_file_equals_host_after_control', {n: peer['files'].get(n, {}).get('sha256') for n in files}, final_ok(files))
    verdict = {'scenario': scen, 'version': r['version'], 'mode': r['mode'], 'checks': j, 'measured': measured,
               'pass': bool(j) and all(v['pass'] for v in j.values())}
    # a verdict is never overwritten (mentor 10. 12.): a later analysis of the same evidence is stored next to it with its own time stamp
    target = ev / 'verdict.json'
    if target.exists():
        target = ev / ('verdict-reanalysis-%s.json' % time.strftime('%Y%m%dT%H%M%S'))
        verdict['reanalysis_of'] = 'verdict.json'
    target.write_text(json.dumps(verdict, indent=1))
    verdict['_written_to'] = target.name
    return verdict


if __name__ == '__main__':
    a = sys.argv[1:]
    if a[0] == 'prepare': prepare(a[1], a[2])
    elif a[0] == 'build': build(a[1])
    elif a[0] == 'host': host(a[1], a[2])
    elif a[0] == 'run': run(a[1], a[2])
    elif a[0] == 'analyze': print(json.dumps(analyze(a[1]), indent=1))
    else: raise SystemExit(__doc__)
