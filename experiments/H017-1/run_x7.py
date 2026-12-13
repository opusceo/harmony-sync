#!/usr/bin/env python3
"""H017 X7: production IdentityStore, PeerStore and ConfigProvider with the real platform seams, on the emulator, against real Syncthing.

Three launches of the lab app (the process is stopped between launches). Launch 1 creates the device identity; the host then
teaches Syncthing A that device ID through its REST API (Syncthing derives the ID from the certificate it receives, so a scan that
works proves it derived the same ID). Launch 2 pairs, enrolls, composes the config and scans; it then damages both records.
Launch 3 shows that damage persists across a restart and is never repaired or replaced until an explicit clear.

usage: python3 experiments/H017-1/run_x7.py prepare|build|run <1.27.2|2.1.2>
"""
import fcntl, hashlib, json, os, re, shutil, signal, subprocess, sys, time, urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_x5 as X  # noqa: E402

HERE, REPO, BUNDLE, hd = X.HERE, X.REPO, X.BUNDLE, X.hd
API = {'A': ('http://127.0.0.1:%d' % X.PORTS['A'][1])}
KEY = 'x5-lab-only-apikey'

EXPECTED = {
    1: ['r1_empty', 'r1_created', 'r1_idempotent', 'r1_no_tmp', 'r1_check_ok', 'r1_key_mismatch', 'r1_bad_key', 'r1_bad_cert', 'r1_expired'],
    2: ['r2_same_identity', 'r2_peer_empty', 'r2_no_config_without_peer', 'r2_not_enrolled', 'r2_foreign_cert_refused', 'r2_still_not_enrolled',
        'r2_enrolled', 'r2_pair_again_refused', 'r2_config_ok', 'r2_scan_ok', 'r2_second_scan_ok', 'r2_peer_corruption_detected',
        'r2_identity_corruption_detected'],
    3: ['r3_identity_corrupt_persists', 'r3_no_regeneration', 'r3_peer_corrupt_persists', 'r3_pair_refused_on_corrupt_peer',
        'r3_new_identity_only_after_clear', 'r3_peer_clear'],
}


def proj7(ver):
    return X.work(ver) / 'proj7'


def sync_project(ver, probe='X7Probe', raw_dir='h017-x7'):
    W = X.work(ver)
    p = proj7(ver)
    if not p.exists():
        shutil.copytree(W / 'proj', p, symlinks=True, ignore=shutil.ignore_patterns('build', '.hvigor', 'oh_modules'))
    shutil.rmtree(p / 'core')
    shutil.copytree(REPO / 'app/core', p / 'core', symlinks=True, ignore=shutil.ignore_patterns('build', '.hvigor', 'oh_modules'))
    pages = p / 'entry/src/main/ets/pages'
    shutil.rmtree(pages); pages.mkdir()
    shutil.copy(HERE / ('probe/%s.ets' % probe), pages / ('%s.ets' % probe))
    (pages / 'Index.ets').write_text("import { %s } from './%s';\n@Entry\n@Component\nstruct Index {\n  build() { Column() { %s() }.width('100%%').height('100%%') }\n}\n" % (probe, probe, probe))
    rf = p / 'entry/src/main/resources/rawfile'
    shutil.rmtree(rf, ignore_errors=True)
    (rf / raw_dir).mkdir(parents=True)
    meta = json.loads((W / 'meta.json').read_text())
    (rf / raw_dir / 'idA.txt').write_text(meta['server_A_device_id'])
    (rf / raw_dir / 'portA.txt').write_text(str(X.PORTS['A'][0]))
    (rf / raw_dir / 'portB.txt').write_text(str(X.PORTS['B'][0]))


def prepare(ver):
    X.prepare(ver)
    sync_project(ver)


def build(ver):
    sync_project(ver)
    proj = proj7(ver)
    env = dict(os.environ, DEVECO_SDK_HOME=str(X.SDK / 'sdk'), JAVA_HOME=os.environ.get('JAVA_HOME', '/usr/lib/jvm/java-21-openjdk-amd64'),
               PATH=':'.join([str(X.SDK / 'tool/node/bin'), str(X.SDK / 'bin'), os.environ['PATH']]))
    subprocess.run(['ohpm', 'install', '--all'], cwd=proj, env=env, capture_output=True, text=True, timeout=300, check=True)
    r = subprocess.run(['hvigorw', 'assembleHap', '--mode', 'module', '-p', 'product=default', '-p', 'buildMode=debug', '--no-daemon'],
                       cwd=proj, env=env, capture_output=True, text=True, timeout=900)
    (X.work(ver) / 'build7.log').write_text(r.stdout[-6000:] + r.stderr[-3000:])
    print(r.stdout[-400:], r.stderr[-400:])
    assert r.returncode == 0 and 'BUILD SUCCESSFUL' in r.stdout, 'build failed'


def rest(method, path, body=None):
    req = urllib.request.Request(API['A'] + path, method=method, headers={'X-API-Key': KEY, 'Content-Type': 'application/json'},
                                 data=None if body is None else json.dumps(body).encode())
    with urllib.request.urlopen(req, timeout=15) as r:
        data = r.read()
    return json.loads(data) if data else None


def teach_syncthing(device_id, ver):
    rest('PUT', '/rest/config/devices/' + device_id, {'deviceID': device_id, 'name': 'x7 phone', 'addresses': ['dynamic'], 'paused': False})
    f = rest('GET', '/rest/config/folders/x5')
    # checkCluster requires exactly two devices on the folder (the peer and us): the host-generated X5 client leaves it
    me = json.loads((X.work(ver) / 'meta.json').read_text())['server_A_device_id']
    f['devices'] = [{'deviceID': me, 'introducedBy': '', 'encryptionPassword': ''}, {'deviceID': device_id, 'introducedBy': '', 'encryptionPassword': ''}]
    rest('PUT', '/rest/config/folders/x5', f)
    assert sorted(d['deviceID'] for d in rest('GET', '/rest/config/folders/x5')['devices']) == sorted([me, device_id])
    known = [d['deviceID'] for d in rest('GET', '/rest/config/devices')]
    assert device_id in known
    time.sleep(2)


def launch(n, ev, tag='H017X7', ticks=120):
    """Starts the app (fresh process), waits for a NEW DONE and returns the H017X7 lines of this launch."""
    base = hd('shell', 'hilog -x | grep %s' % tag, timeout=60).stdout
    base_done = len(re.findall(r'%s: (DONE|FATAL)' % tag, base))
    hd('shell', 'aa force-stop ' + BUNDLE)
    s = hd('shell', 'aa start -a EntryAbility -b ' + BUNDLE); (ev / ('start%d.txt' % n)).write_text(s.stdout + s.stderr)
    text = ''
    for tick in range(ticks):
        time.sleep(1)
        text = '\n'.join(l for l in hd('shell', 'hilog -x | grep %s' % tag, timeout=60).stdout.splitlines() if 'HDC_LOG' not in l)
        if len(re.findall(r'%s: (DONE|FATAL)' % tag, text)) > base_done:
            break
    lines = [l for l in text.splitlines() if tag in l]
    starts = [i for i, l in enumerate(lines) if l.endswith('START run=%d' % n)]
    lines = lines[starts[-1]:] if starts else lines
    (ev / ('hilog-run%d.txt' % n)).write_text('\n'.join(lines) + '\n')
    return lines


def judge(n, lines):
    got = {}
    for l in lines:
        m = re.search(r'CHECK (\w+) (ok|FAIL.*)$', l)
        if m:
            got[m.group(1)] = m.group(2)
    done = any(re.search(r'DONE run=%d fails=0$' % n, l) for l in lines)
    res = {k: {'observed': got.get(k, 'MISSING'), 'pass': got.get(k) == 'ok'} for k in EXPECTED[n]}
    res['done_without_failures'] = {'observed': [l[-40:] for l in lines if 'DONE' in l or 'FATAL' in l], 'pass': done}
    return res


def run(ver):
    W = X.work(ver)
    lock = open('/tmp/harmony-sync-live.lock', 'w')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    ts = time.strftime('%Y%m%dT%H%M%S')
    ev = HERE / 'evidence' / ('x7-%s-%s' % (ver, ts))
    ev.mkdir(parents=True)
    hap = proj7(ver) / 'entry/build/default/outputs/default/entry-default-signed.hap'
    (ev / 'hap.sha256').write_text(hashlib.sha256(hap.read_bytes()).hexdigest() + '  entry-default-signed.hap\n')
    procs, result, crash_before = [], {'start': ts, 'version': ver}, None
    try:
        for name in ('A', 'B'):
            procs.append(X.start_st(ver, W / ('st' + name), name))
        time.sleep(4)
        result['foreign_bundles_before'] = sorted(x.strip() for x in hd('shell', 'bm dump -a').stdout.split() if x.startswith('org.harmonysync.'))
        hd('uninstall', BUNDLE)                                         # a clean app data directory: launch 1 starts from nothing
        i = hd('install', '-r', str(hap)); (ev / 'install.txt').write_text(i.stdout + i.stderr)
        assert 'success' in (i.stdout + i.stderr).lower(), i.stdout + i.stderr
        crash_before = set(re.findall(r'(?:js|cpp)crash-%s\S*\.log' % BUNDLE, hd('shell', 'ls /data/log/faultlog/faultlogger').stdout))
        judged, all_lines = {}, {}
        for n in (1, 2, 3):
            lines = launch(n, ev)
            all_lines[n] = lines
            if n == 1:
                m = [re.search(r'IDENTITY deviceId=(\S+)', l) for l in lines]
                m = [x for x in m if x]
                result['device_id_run1'] = m[0].group(1) if m else None
                if result['device_id_run1']:
                    teach_syncthing(result['device_id_run1'], ver)
                else:
                    break
            judged[n] = judge(n, lines)
        m = [re.search(r'IDENTITY_AFTER_CLEAR deviceId=(\S+)', l) for l in all_lines.get(3, [])]
        result['device_id_after_clear'] = next((x.group(1) for x in m if x), None)
    finally:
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
        (ev / 'uninstall.txt').write_text(''.join([hd('uninstall', BUNDLE).stdout]))
        result['foreign_bundles_after'] = sorted(x.strip() for x in hd('shell', 'bm dump -a').stdout.split() if x.startswith('org.harmonysync.'))
    logA = (W / 'stA/syncthing.log').read_text(errors='replace')
    (ev / 'syncthing-A.log').write_text(logA)
    judgement = {}
    for n, j in judged.items():
        for k, v in j.items():
            judgement['run%d.%s' % (n, k)] = v
    short1 = (result.get('device_id_run1') or '-------')[:7]
    shortc = (result.get('device_id_after_clear') or '-------')[:7]
    est = [a or b for a, b in re.findall(r'Established secure connection (?:to (\w+)|\(device=(\w+))', logA)]   # 1.x and 2.x log formats
    judgement['syncthing_A_saw_device_generated_id'] = {'observed': est.count(short1), 'expected': 'at least 2 (two scans) under the ID the device computed', 'pass': est.count(short1) >= 2}
    judgement['syncthing_A_never_saw_the_post_clear_id'] = {'observed': est.count(shortc), 'expected': 0, 'pass': est.count(shortc) == 0 and shortc != short1}
    judgement['no_new_crash'] = {'observed': new, 'expected': [], 'pass': new == []}
    judgement['foreign_bundles_unchanged'] = {'observed': [result['foreign_bundles_before'], result['foreign_bundles_after']],
                                              'pass': [b for b in result['foreign_bundles_before'] if b != BUNDLE] == [b for b in result['foreign_bundles_after'] if b != BUNDLE]}
    result['judgement'] = judgement
    result['all_pass'] = all(v['pass'] for v in judgement.values()) and set(judged) == {1, 2, 3}
    (ev / 'result.json').write_text(json.dumps(result, indent=2))
    print(json.dumps({k: v for k, v in result.items() if k != 'judgement'}, indent=2))
    print('\n'.join('%-60s %s %s' % (k, 'PASS' if v['pass'] else 'FAIL', v['observed'] if not v['pass'] else '') for k, v in judgement.items()))
    print('evidence', ev)


if __name__ == '__main__':
    {'prepare': prepare, 'build': build, 'run': run}[sys.argv[1]](sys.argv[2])
