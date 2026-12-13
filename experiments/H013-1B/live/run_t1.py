#!/usr/bin/env python3
"""H013.2-TIMING-01: the probe T1Probe on the emulator, with an independent host supervisor (protocol: experiments/H013-1B/TIMING-01.md).

usage: python3 experiments/H013-1B/live/run_t1.py prepare <ver> <plan>      plan = experiments/H013-1B/live/t1-plans/<plan>.txt
       python3 experiments/H013-1B/live/run_t1.py build <ver>
       python3 experiments/H013-1B/live/run_t1.py run <ver> <label> <launches>
       python3 experiments/H013-1B/live/run_t1.py watch-eb|watch-ea <ver>     R-EB/R-EA: run_e1.py run (unchanged probe) + the host supervisor
One launch of the app = one line (block) of the plan. The supervisor runs on the host, polls the process every second through hdc and never
depends on the app's timers; every launch has a hard cap. On a silence (a live process whose journal has no new line for >= 6 s) it captures
dumpcatcher, the state and wchan of every thread and the kernel stack of the main thread, again after 30 s, observes 60 s more and stops.
env: H017_SCRATCH (signing profile, outside the repository)
"""
import fcntl, hashlib, json, os, re, shutil, socket, ssl, subprocess, sys, threading, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE))
import run_e1 as E1  # noqa: E402

X, X7, hd, BUNDLE = E1.X, E1.X7, E1.hd, E1.BUNDLE
TAG = 'H013T1'
PORT_DRAIN, PORT_STALL, PORT_STALLCLOSE = 22971, 22972, 22973
STALL_S = 14
SANDBOX = '/data/app/el2/100/base/%s/haps/entry/files/t1' % BUNDLE
EVROOT = HERE.parent / 'evidence' / 'timing-01'
SILENCE_S, RECHECK_S, AFTER_S = 6, 30, 60


def proj(ver):
    return X.work(ver) / 'proj-t1'


def prepare(ver, plan):
    X.prepare(ver)
    W = X.work(ver)
    p = proj(ver)
    if p.exists():
        shutil.rmtree(p)
    shutil.copytree(W / 'proj', p, symlinks=True, ignore=shutil.ignore_patterns('build', '.hvigor', 'oh_modules'))
    shutil.rmtree(p / 'core')
    shutil.copytree(REPO / 'app/core', p / 'core', symlinks=True, ignore=shutil.ignore_patterns('build', '.hvigor', 'oh_modules'))
    pages = p / 'entry/src/main/ets/pages'
    shutil.rmtree(pages); pages.mkdir()
    shutil.copy(HERE / 'T1Probe.ets', pages / 'T1Probe.ets')
    (pages / 'Index.ets').write_text("import { T1Probe } from './T1Probe';\n@Entry\n@Component\nstruct Index {\n  build() { Column() { T1Probe() }.width('100%').height('100%') }\n}\n")
    rf = p / 'entry/src/main/resources/rawfile'
    shutil.rmtree(rf, ignore_errors=True)
    (rf / 'h0131b').mkdir(parents=True)
    key, crt = W / 't1srv.key', W / 't1srv.pem'
    X.sh(['openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', str(key)], check=True)
    X.sh(['openssl', 'req', '-new', '-x509', '-key', str(key), '-days', '30', '-subj', '/CN=syncthing', '-addext', 'subjectAltName=DNS:syncthing',
          '-addext', 'basicConstraints=critical,CA:FALSE', '-out', str(crt)], check=True)
    shutil.copy(crt, rf / 'h0131b/srv.pem')
    (rf / 'h0131b/srv.sha256').write_text(X.sha_der(crt))
    for nm, pt in (('DRAIN', PORT_DRAIN), ('STALL', PORT_STALL), ('STALLCLOSE', PORT_STALLCLOSE)):
        (rf / ('h0131b/port%s.txt' % nm)).write_text(str(pt))
    planfile = HERE / 't1-plans' / (plan + '.txt')
    shutil.copy(planfile, rf / 'h0131b/plan.txt')
    (W / 't1-plan.txt').write_text(plan + '\n' + planfile.read_text())
    print('prepared', p, 'plan', plan)


def build(ver):
    p = proj(ver)
    env = dict(os.environ, DEVECO_SDK_HOME=str(X.SDK / 'sdk'), JAVA_HOME=os.environ.get('JAVA_HOME', '/usr/lib/jvm/java-21-openjdk-amd64'),
               PATH=':'.join([str(X.SDK / 'tool/node/bin'), str(X.SDK / 'bin'), os.environ['PATH']]))
    subprocess.run(['ohpm', 'install', '--all'], cwd=p, env=env, capture_output=True, text=True, timeout=300, check=True)
    r = subprocess.run(['hvigorw', 'assembleHap', '--mode', 'module', '-p', 'product=default', '-p', 'buildMode=debug', '--no-daemon'],
                       cwd=p, env=env, capture_output=True, text=True, timeout=900)
    (X.work(ver) / 'build-t1.log').write_text(r.stdout[-6000:] + r.stderr[-3000:])
    assert r.returncode == 0 and 'BUILD SUCCESSFUL' in r.stdout, 'build failed'
    (X.work(ver) / 't1-built.txt').write_text(time.strftime('%Y%m%dT%H%M%S'))
    print('BUILD SUCCESSFUL t1')


def now_ms():
    return int(time.time() * 1000)


class PeerServer(threading.Thread):
    """Synthetic TLS peer with time-stamped phases. drain: Hello, then reads to EOF. stall: Hello, no read for STALL_S, then reads (EB_H).
    stallclose: Hello, no read for STALL_S, then closes without reading (EA_C). One connection at a time, like run_e1.LabServer."""
    def __init__(self, W, port, mode):
        super().__init__(daemon=True)
        self.mode, self.log, self.n = mode, [], 0
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(str(W / 't1srv.pem'), str(W / 't1srv.key'))
        self.ctx = ctx
        self.ls = socket.socket(); self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self.ls.bind(('127.0.0.1', port)); self.ls.listen(4); self.ls.settimeout(1)
        self.stop = False

    def ev(self, what):
        self.log.append('%d %s#%d %s' % (now_ms(), self.mode, self.n, what))

    def run(self):
        while not self.stop:
            try:
                raw, _ = self.ls.accept()
            except OSError:
                continue
            self.n += 1; self.ev('accepted')
            try:
                c = self.ctx.wrap_socket(raw, server_side=True); self.ev('tls_ok')
                c.sendall(E1.bep_hello()); self.ev('hello_sent')
                if self.mode in ('stall', 'stallclose'):
                    self.ev('stall_begin'); time.sleep(STALL_S); self.ev('stall_end')
                if self.mode == 'stallclose':
                    self.ev('closing_without_read')
                else:
                    c.settimeout(2); got = 0; t0 = time.time(); self.ev('read_begin')
                    try:
                        while time.time() - t0 < 60:
                            d = c.recv(65536)
                            if not d:
                                self.ev('eof'); break
                            got += len(d)
                    except (socket.timeout, OSError) as e:
                        self.ev('read_stop %s' % type(e).__name__)
                    self.ev('read_bytes %d' % got)
                c.close(); self.ev('closed')
            except Exception as e:
                self.ev('server_error %s' % type(e).__name__)


SUP_CMD = ('P=$(pidof %s); echo "P=$P"; echo "D=$(date +%%s%%3N)"; if [ -n "$P" ]; then echo "S=$(cat /proc/$P/task/$P/stat)"; '
           'echo "W=$(cat /proc/$P/task/$P/wchan)"; echo "N=$(ls /proc/$P/task | wc -l)"; echo "J=$(tail -n 1 %s 2>/dev/null)"; fi')
CAP_CMD = ('P=$(pidof %s); echo "== threads (tid state utime stime wchan comm)"; for t in /proc/$P/task/*; do echo "$(basename $t) $(cut -d\' \' -f3,14,15 $t/stat 2>/dev/null) '
           '$(cat $t/wchan 2>/dev/null) $(cat $t/comm 2>/dev/null)"; done; echo "== main kernel stack"; cat /proc/$P/task/$P/stack; echo "== cgroup"; cat /proc/$P/cgroup; '
           'echo "== freezer"; for f in $(grep -o "freezer:[^ ]*" /proc/$P/cgroup | cut -d: -f2); do cat /sys/fs/cgroup/freezer$f/freezer.state 2>/dev/null; done; '
           'echo "== dumpcatcher"; dumpcatcher -p $P')


def stat_fields(s):
    """/proc/<pid>/task/<tid>/stat -> (state, utime, stime); the comm field may contain spaces."""
    try:
        rest = s[s.rindex(')') + 2:].split()
        return rest[0], int(rest[11]), int(rest[12])
    except (ValueError, IndexError):
        return None, None, None


class Supervisor(threading.Thread):
    """Host-side observer of one launch, with a hard cap. journal=None: no journal (R-EB/R-EA), silence is judged on the probe's hilog."""
    def __init__(self, ev, name, journal, cap_s, done_re, hilog_tag):
        super().__init__(daemon=True)
        self.ev, self.name, self.journal, self.cap_s, self.done_re, self.tag = ev, name, journal, cap_s, done_re, hilog_tag
        self.samples, self.silences, self.done, self.stop_req, self.ended = [], [], False, False, ''
        self.f = open(ev / ('supervisor-%s.jsonl' % name), 'w')

    def capture(self, label):
        r = hd('shell', CAP_CMD % BUNDLE, timeout=120)
        (self.ev / ('capture-%s-s%d-%s.txt' % (self.name, len(self.silences), label))).write_text(r.stdout + r.stderr)
        if label == 't0':
            try:
                self.syslog_gaps()
            except Exception as e:                       # apparatus: a failing statistic must not end the supervision (K2 run 7)
                (self.ev / ('capture-%s-s%d-syslog-gaps.json' % (self.name, len(self.silences)))).write_text(json.dumps({'error': type(e).__name__}))

    def syslog_gaps(self):
        # Is the whole guest stalled around the silence? Statistics of the system-wide hilog only (no raw system log is kept):
        # the largest gap between consecutive lines of other processes in the last 120 s, and lines per second.
        raw = hd('shell', 'hilog -x | grep -v HDC_LOG | tail -n 6000', timeout=60).stdout.splitlines()
        pts = []
        for l in raw:
            m = re.match(r'(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)\.(\d\d\d)', l)
            if m and ' %s' % TAG not in l:
                mo, d, h, mi, se, ms = (int(x) for x in m.groups())
                pts.append(((d * 24 + h) * 3600 + mi * 60 + se) * 1000 + ms)
        pts.sort()
        if not pts:
            return
        win = [t for t in pts if t >= pts[-1] - 120000]
        gaps = sorted(((b - a, a) for a, b in zip(win, win[1:])), reverse=True)[:5]
        per_s = {}
        for t in win:
            per_s[t // 1000] = per_s.get(t // 1000, 0) + 1
        out = {'window_ms': [win[0], win[-1]] if win else None, 'lines': len(win), 'largest_gaps_ms': [g for g, _ in gaps],
               'largest_gap_at_rel_ms': [a - win[-1] for _, a in gaps], 'seconds_without_any_line': (win[-1] // 1000 - win[0] // 1000 + 1) - len(per_s)}
        (self.ev / ('capture-%s-s%d-syslog-gaps.json' % (self.name, len(self.silences)))).write_text(json.dumps(out, indent=1))

    def poke(self):
        # TIMING-01 section 6 (change 2): one touch tap on the probe page; does an external event wake a silent main loop?
        r = hd('shell', 'uinput -T -c 180 360', timeout=30)
        self.silences[-1]['poke_host_ms'] = now_ms(); self.silences[-1]['poke_out'] = (r.stdout + r.stderr).strip()[:120]

    def run(self):
        t_start = time.time(); last_line, last_change, last_hilog, hil = None, time.time(), 0.0, ''
        silence_at = None; captured2 = False
        while True:
            el = time.time() - t_start
            if el > self.cap_s:
                self.ended = 'cap'; break
            if self.stop_req:
                self.ended = 'stopped'; break
            cmd = SUP_CMD % (BUNDLE, self.journal if self.journal else '/dev/null')
            try:
                out = hd('shell', cmd, timeout=20).stdout
            except Exception as e:
                out = 'hd_error %s' % type(e).__name__
            kv = dict(l.split('=', 1) for l in out.splitlines() if '=' in l[:3])
            st, ut, stt = stat_fields(kv.get('S', ''))
            line = kv.get('J', '')
            if time.time() - last_hilog >= 3:
                last_hilog = time.time()
                try:
                    hl = hd('shell', 'hilog -x | grep "%s: " | grep -v HDC_LOG | tail -n 1' % self.tag, timeout=30).stdout.strip()
                except Exception:
                    hl = ''
                hil = hl[:200]
            probe_line = line if self.journal else hil
            if 'POKE' in probe_line:                         # a reaction to our own tap is not a heartbeat (section 6, change 2)
                probe_line = last_line or ''
            if probe_line and probe_line != last_line:
                last_line, last_change = probe_line, time.time()
            sample = {'host_ms': now_ms(), 'el': round(el, 1), 'pid': kv.get('P', ''), 'dev_ms': kv.get('D', ''), 'state': st, 'utime': ut, 'stime': stt,
                      'wchan': kv.get('W', ''), 'threads': kv.get('N', ''), 'journal': line[:160], 'hilog': hil}
            self.f.write(json.dumps(sample) + '\n'); self.f.flush()
            self.samples.append(sample)
            if probe_line and re.search(self.done_re, probe_line):
                self.done = True; self.ended = 'done'; break
            alive = bool(kv.get('P', '').strip())
            gap = time.time() - last_change
            limit = SILENCE_S if self.journal else 150      # without a journal: the eb/ea probe has planned quiet waits up to ~120 s (Ping, peer end)
            if alive and last_line is not None and gap >= limit and silence_at is None:
                silence_at = time.time()
                self.silences.append({'host_ms': now_ms(), 'gap_s': round(gap, 1), 'last_line': last_line[:200], 'state': st, 'wchan': kv.get('W', '')})
                self.capture('t0')
            if silence_at is not None and not captured2 and time.time() - silence_at >= RECHECK_S:
                captured2 = True; self.capture('t30'); self.poke()
            if silence_at is not None and last_change > silence_at:
                self.silences[-1]['recovered_after_s'] = round(last_change - silence_at, 1)
                self.silences[-1]['recovered_host_ms'] = int(last_change * 1000)
                silence_at = None; captured2 = False
            if silence_at is not None and time.time() - silence_at >= RECHECK_S + AFTER_S:
                self.ended = 'silence'; break
            if os.environ.get('T1_QUIET') == '1':           # K3 control (section 6): no per-second hdc traffic; the journal is judged afterwards
                time.sleep(30)
            else:
                time.sleep(max(0.0, 1.0 - (time.time() - t_start - el)))
        self.f.close()


def foreign():
    return sorted(x.strip() for x in hd('shell', 'bm dump -a').stdout.split() if x.startswith('org.harmonysync.'))


def crashes():
    return set(re.findall(r'(?:js|cpp)crash-%s\S*\.log' % BUNDLE, hd('shell', 'ls /data/log/faultlog/faultlogger').stdout))


def plan_lines(ver):
    t = (X.work(ver) / 't1-plan.txt').read_text().splitlines()
    return t[0], [l.strip() for l in t[1:] if l.strip()]


def block_cap(block):
    per = {'V1': 30, 'V2': 20, 'V3': 75, 'V4': 60, 'V5': 60, 'V6': 60}
    s = 0
    for item in block.split(','):
        v, n = item.strip().split('x'); s += per.get(v, 60) * int(n)
    return s + 120


def pull_crashes(ev, before):
    new = sorted(crashes() - before)
    for nme in new:
        tmp = ev / ('.' + nme)
        hd('file', 'recv', '/data/log/faultlog/faultlogger/' + nme, str(tmp))
        if tmp.exists():
            (ev / (nme + '.head.txt')).write_text(tmp.read_text(errors='replace').split('\nHiLog:')[0]); tmp.unlink()
    return new


def run(ver, label, launches):
    W = X.work(ver)
    lock = open('/tmp/harmony-sync-live.lock', 'w')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    ts = time.strftime('%Y%m%dT%H%M%S')
    ev = EVROOT / ('t1-%s-%s-%s' % (label, ver, ts)); ev.mkdir(parents=True)
    plan_name, blocks = plan_lines(ver)
    hap = proj(ver) / 'entry/build/default/outputs/default/entry-default-signed.hap'
    result = {'start': ts, 'version': ver, 'label': label, 'plan': plan_name, 'blocks': blocks, 'built': (W / 't1-built.txt').read_text(),
              'hap_sha256': hashlib.sha256(hap.read_bytes()).hexdigest(), 'launches': []}
    servers = [PeerServer(W, PORT_DRAIN, 'drain'), PeerServer(W, PORT_STALL, 'stall'), PeerServer(W, PORT_STALLCLOSE, 'stallclose')]
    for sv in servers: sv.start()
    try:
        result['foreign_bundles_before'] = foreign()
        hd('uninstall', BUNDLE)
        i = hd('install', '-r', str(hap)); (ev / 'install.txt').write_text(i.stdout + i.stderr)
        assert 'success' in (i.stdout + i.stderr).lower(), i.stdout + i.stderr
        before = crashes()
        for n in range(1, int(launches) + 1):
            block = blocks[n - 1] if n <= len(blocks) else ''
            hd('shell', 'aa force-stop ' + BUNDLE); time.sleep(1)
            sup = Supervisor(ev, 'run%d' % n, '%s/journal-%d.txt' % (SANDBOX, n), block_cap(block) if block else 120, r'DONE run=%d' % n, TAG)
            t0 = now_ms()
            s = hd('shell', 'aa start -a EntryAbility -b ' + BUNDLE); (ev / ('start%d.txt' % n)).write_text(s.stdout + s.stderr)
            sup.start()
            stops = [int(x) for x in os.environ.get('T1_STOP', '').split(',') if x.strip()]
            if stops:                                   # K2 (exploratory, section 6 change 3): SIGSTOP for stops[n-1] s, 12 s after the start
                d = stops[(n - 1) % len(stops)]; time.sleep(12)
                pid = hd('shell', 'pidof ' + BUNDLE).stdout.strip()
                t_stop = now_ms(); hd('shell', 'kill -STOP ' + pid); time.sleep(d); hd('shell', 'kill -CONT ' + pid); t_cont = now_ms()
                (ev / ('sigstop-run%d.txt' % n)).write_text('pid=%s stop_ms=%d cont_ms=%d seconds=%d\n' % (pid, t_stop, t_cont, d))
            sup.join()
            hl = hd('shell', 'hilog -x | grep "%s: "' % TAG, timeout=60).stdout.splitlines()
            idx = [k for k, l in enumerate(hl) if l.endswith('START run=%d' % n) or ('START run=%d' % n) in l]
            hl = hl[idx[-1]:] if idx else hl
            (ev / ('hilog-run%d.txt' % n)).write_text('\n'.join(l for l in hl if 'HDC_LOG' not in l) + '\n')
            hd('file', 'recv', '%s/journal-%d.txt' % (SANDBOX, n), str(ev / ('journal-run%d.txt' % n)))
            result['launches'].append({'n': n, 'block': block, 'host_start_ms': t0, 'ended': sup.ended, 'done': sup.done, 'silences': sup.silences})
            print('launch', n, block, 'ended', sup.ended, 'silences', len(sup.silences), flush=True)
    finally:
        hd('shell', 'aa force-stop ' + BUNDLE)
        time.sleep(1)
        for sv in servers: sv.stop = True
        time.sleep(2)
        (ev / 'servers.txt').write_text('\n'.join(l for sv in servers for l in sv.log) + '\n')
        result['new_crash_logs'] = pull_crashes(ev, before if 'before' in dir() else crashes())
        (ev / 'uninstall.txt').write_text(hd('uninstall', BUNDLE).stdout)
        result['foreign_bundles_after'] = foreign()
        (ev / 'result.json').write_text(json.dumps(result, indent=2))
    print('evidence', ev)


def watch(ver, variant):
    """R-EB / R-EA: the unchanged run_e1.py run (its own lock) in a subprocess, with this supervisor (no journal; hilog of the probe)."""
    ts = time.strftime('%Y%m%dT%H%M%S')
    ev = EVROOT / ('r-%s-%s-%s' % (variant, ver, ts)); ev.mkdir(parents=True)
    env = dict(os.environ)
    proc = subprocess.Popen([sys.executable, str(HERE / 'run_e1.py'), 'run', ver, variant], stdout=open(ev / 'run_e1-output.txt', 'w'), stderr=subprocess.STDOUT, env=env)
    # wait until run_e1 has launched the second (measured) start of the app: a fresh pid after launch 1
    sup = Supervisor(ev, 'launch2', None, 900 if variant == 'eb' else 600, r'H0131bE1: (DONE|FATAL) run=2', 'H0131bE1')
    # hilog remembers earlier runs: wait for one MORE 'START run=2' than before this run
    count = lambda: int((hd('shell', 'hilog -x | grep -c "H0131bE1: START run=2"', timeout=30).stdout.strip() or '0').split()[0])
    base = count(); t0 = time.time()
    while time.time() - t0 < 300 and proc.poll() is None:
        if count() > base:
            break
        time.sleep(2)
    sup.start()
    proc.wait(timeout=1500)
    sup.stop_req = True; sup.join(timeout=60)
    out = (ev / 'run_e1-output.txt').read_text()
    m = re.search(r'evidence (\S+)', out)
    res = {'variant': variant, 'version': ver, 'run_e1_evidence': m.group(1).replace(str(REPO) + '/', '') if m else None, 'ended': sup.ended,
           'silences': sup.silences, 'all_pass': 'all_pass True' in out}
    (ev / 'result.json').write_text(json.dumps(res, indent=2))
    print(json.dumps(res))


if __name__ == '__main__':
    a = sys.argv[1:]
    if a[0] == 'prepare': prepare(a[1], a[2])
    elif a[0] == 'build': build(a[1])
    elif a[0] == 'run': run(a[1], a[2], a[3])
    elif a[0] == 'watch-eb': watch(a[1], 'eb')
    elif a[0] == 'watch-ea': watch(a[1], 'ea')
