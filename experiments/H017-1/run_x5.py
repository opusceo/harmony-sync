#!/usr/bin/env python3
"""H017 X5 (negative pin tests) and X3 (Syncthing 2.1.2) with the PRODUCTION SyncSession.scan().

Two real Syncthing instances of the same version on 127.0.0.1 (A = the paired peer, B = the same device after its
certificate changed), both configured to know our client device and to share the folder 'x5'. The probe runs the cases
listed in probe/X5Probe.ets against them. Nothing is published: no discovery, no relay, no real folder.

usage: python3 experiments/H017-1/run_x5.py prepare <1.27.2|2.1.2>
       python3 experiments/H017-1/run_x5.py build   <ver>
       python3 experiments/H017-1/run_x5.py run     <ver>
"""
import fcntl, hashlib, json, os, re, resource, shutil, signal, subprocess, sys, time
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from deviceid import device_id  # noqa: E402

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SCR = Path(os.environ['H017_SCRATCH'])   # holds h017lab.p7b (signing profile, never in the repo)
BASE_SDK = Path(os.environ['OHOS_BASE_SDK_HOME'])
HDC = str(BASE_SDK / '23/toolchains/hdc')
TARGET = '127.0.0.1:55555'
BUNDLE = 'org.harmonysync.h017lab'
PROBE = SCR / 'probe-config'
SDK = Path(os.environ['HARMONY_TOOL_HOME'])
BIN = {v: REPO / ('experiments/R018-interop/runtime/st-%s/syncthing' % v) for v in ('1.27.2', '2.1.2')}
PORTS = {'A': (22951, 18451), 'B': (22952, 18452)}


def sh(cmd, **kw):
    kw.setdefault('text', True)
    return subprocess.run(cmd, capture_output=True, **kw)


def sha_der(pem):
    return hashlib.sha256(sh(['openssl', 'x509', '-in', str(pem), '-outform', 'DER'], text=False).stdout).hexdigest()


def der_bytes(pem):
    return sh(['openssl', 'x509', '-in', str(pem), '-outform', 'DER'], text=False).stdout


def work(ver):
    return SCR / ('x5-' + ver)


def make_home(ver, d, lport, gport, key, our_id):
    d.mkdir(parents=True)
    (d / 'folder/.stfolder').mkdir(parents=True)
    (d / 'folder/x5-file.dat').write_bytes(b'H017-X5-' * 2000)
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(d), 'XDG_CONFIG_HOME': str(d), 'STNOUPGRADE': '1'}
    args = [str(BIN[ver]), 'generate', '--home', str(d)] + (['--skip-port-probing'] if ver == '1.27.2' else ['--no-port-probing'])
    r = subprocess.run(args, env=env, capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stderr[:300]
    root = ET.parse(d / 'config.xml').getroot()
    self_id = [x.get('id') for x in root.findall('device') if x.get('id') != our_id][0]
    ours = ET.SubElement(root, 'device'); ours.set('id', our_id); ours.set('name', 'h017 x5 client')
    folder = root.find('folder')
    if folder is None:
        folder = ET.SubElement(root, 'folder')
    folder.set('id', 'x5'); folder.set('path', str(d / 'folder')); folder.set('type', 'sendreceive'); folder.set('label', 'x5')
    for c in list(folder):
        if c.tag in ('device', 'encryptionPassword'):
            folder.remove(c)
    for dev in (self_id, our_id):
        ET.SubElement(folder, 'device').set('id', dev)
    o = root.find('options')
    for x in list(o):
        if x.tag in ('globalAnnounceServer', 'listenAddress', 'stunServer', 'defaultFolderPath'):
            o.remove(x)
    for k, v in {'listenAddress': 'tcp://127.0.0.1:%d' % lport, 'globalAnnounceEnabled': 'false', 'localAnnounceEnabled': 'false',
                 'relaysEnabled': 'false', 'natEnabled': 'false', 'startBrowser': 'false', 'urAccepted': '-1',
                 'autoUpgradeIntervalH': '0', 'crashReportingEnabled': 'false', 'announceLANAddresses': 'false'}.items():
        for x in o.findall(k):
            o.remove(x)
        ET.SubElement(o, k).text = v
    g = root.find('gui'); g.set('enabled', 'true'); g.set('tls', 'false')
    for x in list(g):
        g.remove(x)
    ET.SubElement(g, 'address').text = '127.0.0.1:%d' % gport
    ET.SubElement(g, 'apikey').text = key
    ET.indent(root); ET.ElementTree(root).write(d / 'config.xml', encoding='utf-8', xml_declaration=True)
    return self_id


def prepare(ver):
    W = work(ver)
    if W.exists():
        shutil.rmtree(W)
    (W / 'raw').mkdir(parents=True)
    for n, cn in (('client', 'syncthing'), ('wrong', 'unrelated-self-signed')):
        sh(['openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', str(W / (n + '.key'))], check=True)
        sh(['openssl', 'req', '-new', '-x509', '-key', str(W / (n + '.key')), '-days', '30', '-subj', '/CN=' + cn,
            '-addext', 'subjectAltName=DNS:' + cn, '-addext', 'basicConstraints=critical,CA:FALSE',
            '-out', str(W / (n + '.pem'))], check=True)
    our_id = device_id(der_bytes(W / 'client.pem'))
    ids = {}
    for name in ('A', 'B'):
        lport, gport = PORTS[name]
        ids[name] = make_home(ver, W / ('st' + name), lport, gport, 'x5-lab-only-apikey', our_id)
    raw = W / 'raw'
    shutil.copy(W / 'stA/cert.pem', raw / 'caA.pem')
    shutil.copy(W / 'stB/cert.pem', raw / 'caB.pem')
    for n in ('wrong.pem', 'client.pem', 'client.key'):
        shutil.copy(W / n, raw / n)
    (raw / 'pinA.hex').write_text(sha_der(W / 'stA/cert.pem'))
    (raw / 'pinB.hex').write_text(sha_der(W / 'stB/cert.pem'))
    (raw / 'local.hex').write_text(sha_der(W / 'client.pem'))
    (raw / 'portA.txt').write_text(str(PORTS['A'][0]))
    (raw / 'portB.txt').write_text(str(PORTS['B'][0]))
    meta = {'version': ver, 'client_device_id': our_id, 'server_A_device_id': ids['A'], 'server_B_device_id': ids['B'],
            'pinA': (raw / 'pinA.hex').read_text(), 'pinB': (raw / 'pinB.hex').read_text(), 'client_der_sha256': (raw / 'local.hex').read_text(),
            'A_ne_B': ids['A'] != ids['B']}
    assert meta['A_ne_B'] and meta['pinA'] != meta['pinB']
    (W / 'meta.json').write_text(json.dumps(meta, indent=2))
    print(json.dumps(meta, indent=2))
    # scratch project: the real app/ tree (core HAR + lab entry), only the X5 page, bundle h017lab, own profile
    proj = W / 'proj'
    shutil.copytree(REPO / 'app', proj, symlinks=True, ignore=shutil.ignore_patterns('build', '.hvigor', 'entry_prod', 'oh_modules', 'local.properties'))
    sig = proj / 'signatures'
    shutil.copytree(PROBE / 'signatures', sig)
    shutil.copy(SCR / 'h017lab.p7b', sig / 'app1-profile.p7b')
    bp = json.loads(re.sub(r'//.*', '', (PROBE / 'build-profile.json5').read_text()))
    signing = bp['app']['signingConfigs']
    (proj / 'build-profile.json5').write_text(json.dumps({
        'app': {'signingConfigs': signing,
                'products': [{'name': 'default', 'signingConfig': 'default', 'bundleName': BUNDLE, 'compileSdkVersion': 23,
                              'compatibleSdkVersion': 23, 'runtimeOS': 'OpenHarmony'}],
                'buildModeSet': [{'name': 'debug'}, {'name': 'release'}]},
        'modules': [{'name': 'core', 'srcPath': './core'},
                    {'name': 'entry', 'srcPath': './entry', 'targets': [{'name': 'default', 'applyToProducts': ['default']}]}]}, indent=2))
    app = proj / 'AppScope/app.json5'
    app.write_text(app.read_text().replace('org.harmonysync.probe', BUNDLE))
    pages = proj / 'entry/src/main/ets/pages'
    shutil.rmtree(pages); pages.mkdir()
    shutil.copy(HERE / 'probe/X5Probe.ets', pages / 'X5Probe.ets')
    (pages / 'Index.ets').write_text("import { X5Probe } from './X5Probe';\n@Entry\n@Component\nstruct Index {\n  build() { Column() { X5Probe() }.width('100%').height('100%') }\n}\n")
    rf = proj / 'entry/src/main/resources/rawfile'
    shutil.rmtree(rf, ignore_errors=True)
    (rf / 'h017-x5').mkdir(parents=True)
    for p in raw.iterdir():
        shutil.copy(p, rf / 'h017-x5' / p.name)
    mj = proj / 'entry/src/main/module.json5'
    mj.write_text(mj.read_text().replace('      {\n        "name": "ohos.permission.FILE_ACCESS_PERSIST"\n      },\n', ''))
    assert 'FILE_ACCESS_PERSIST' not in mj.read_text()
    (proj / 'local.properties').write_text(f'sdk.dir={BASE_SDK}\n')
    print('prepared', proj)


def build(ver):
    proj = work(ver) / 'proj'
    env = dict(os.environ, DEVECO_SDK_HOME=str(SDK / 'sdk'), JAVA_HOME=os.environ.get('JAVA_HOME', '/usr/lib/jvm/java-21-openjdk-amd64'),
               PATH=':'.join([str(SDK / 'tool/node/bin'), str(SDK / 'bin'), os.environ['PATH']]))
    subprocess.run(['ohpm', 'install', '--all'], cwd=proj, env=env, capture_output=True, text=True, timeout=300, check=True)
    r = subprocess.run(['hvigorw', 'assembleHap', '--mode', 'module', '-p', 'product=default', '-p', 'buildMode=debug', '--no-daemon'],
                       cwd=proj, env=env, capture_output=True, text=True, timeout=900)
    (work(ver) / 'build.log').write_text(r.stdout[-6000:] + r.stderr[-3000:])
    print(r.stdout[-700:], r.stderr[-700:])
    assert r.returncode == 0 and 'BUILD SUCCESSFUL' in r.stdout, 'build failed'


def limits():
    os.setsid()
    resource.setrlimit(resource.RLIMIT_AS, (6 << 30, 6 << 30)); resource.setrlimit(resource.RLIMIT_CPU, (900, 900))
    resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 1024))


def start_st(ver, d, name):
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(d), 'XDG_CONFIG_HOME': str(d), 'STNOUPGRADE': '1', 'STNODEFAULTFOLDER': '1',
           'STTRACE': 'protocol,connections', 'STNORESTART': '1'}
    args = ([str(BIN[ver]), '--home', str(d), '--no-browser', '--no-restart'] if ver == '1.27.2'
            else [str(BIN[ver]), 'serve', '--home', str(d), '--no-browser', '--no-upgrade'])
    log = open(d / 'syncthing.log', 'wb')
    p = subprocess.Popen(args, env=env, stdout=log, stderr=subprocess.STDOUT, preexec_fn=limits)
    for _ in range(80):
        if sh(['bash', '-c', 'ss -ltn | grep -q ":%d "' % PORTS[name][0]]).returncode == 0:
            return p, log
        time.sleep(0.5)
    raise RuntimeError('syncthing %s did not listen' % name)


def hd(*a, timeout=60):
    return sh([HDC, '-t', TARGET] + list(a), timeout=timeout)


def judge(lines, logA, logB):
    """Expectations are fixed here, before the run's output is read; the probe prints them too."""
    got = {}
    for l in lines:
        m = re.search(r'CASE (\w+) end (.*)$', l)
        if m:
            got[m.group(1)] = m.group(2)
    est = lambda t: len(re.findall(r'Established secure connection', t))
    rules = {
        'P': lambda v: v.startswith('SCAN_OK'),
        'P2': lambda v: v.startswith('SCAN_OK'),
        'N1': lambda v: 'phase=connecting' in v and 'server certificate rejected' in v,
        'N3': lambda v: 'phase=connecting' in v and 'server certificate rejected' in v,
        'N2': lambda v: v.startswith('SCAN_FAILED') and 'phase=connecting' in v and 'server certificate rejected' not in v,
        'N4': lambda v: v.startswith('SCAN_FAILED') and 'phase=connecting' in v and 'server certificate rejected' not in v,
        'N5': lambda v: v.startswith('SCAN_FAILED'),
    }
    for k in sorted(x for x in got if re.fullmatch(r'R\d\d', x)):
        rules[k] = rules['N2']
    for n in range(1, 21):
        rules.setdefault('R%02d' % n, rules['N2'])                 # a missing repeat is a failure, not a pass
    rules['E1'] = lambda v: 'fetched_digest_matches_device_id=true' in v and 'scan_with_fetched_cert=SCAN_OK' in v   # right device id
    rules['E2'] = lambda v: 'fetched_digest_matches_device_id=true' in v and 'scan_with_fetched_cert=SCAN_OK' in v   # B with B's id
    rules['E3'] = lambda v: 'fetched_digest_matches_device_id=false' in v and 'scan_with_fetched_cert=not-run' in v  # B presented for A's id
    res = {k: {'observed': got.get(k, 'MISSING'), 'pass': k in got and rules[k](got[k])} for k in rules}
    res['server_A_established'] = {'observed': est(logA), 'expected': 3, 'pass': est(logA) == 3}   # P, P2 and the pinned scan of E1; a fetch-only connection ends before Hello and is not logged
    res['server_B_established'] = {'observed': est(logB), 'expected': 1, 'pass': est(logB) == 1}   # only the pinned scan of E2 (B presented for its own device ID); E3 never scans
    return res


def run(ver):
    W = work(ver)
    lock = open('/tmp/harmony-sync-live.lock', 'w')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    ts = time.strftime('%Y%m%dT%H%M%S')
    ev = HERE / 'evidence' / (('x5mut-%s-%s' if os.environ.get('X5_MUTANT') else 'x5-%s-%s') % (ver, ts))
    ev.mkdir(parents=True)
    hap = W / 'proj/entry/build/default/outputs/default/entry-default-signed.hap'
    (ev / 'hap.sha256').write_text(hashlib.sha256(hap.read_bytes()).hexdigest() + '  entry-default-signed.hap\n')
    shutil.copy(W / 'meta.json', ev / 'meta.json')
    procs = []
    result = {'start': ts, 'version': ver}
    try:
        for name in ('A', 'B'):
            procs.append(start_st(ver, W / ('st' + name), name))
        time.sleep(4)
        before = hd('shell', 'bm dump -a').stdout
        result['foreign_bundles_before'] = sorted(x.strip() for x in before.split() if x.startswith('org.harmonysync.'))
        i = hd('install', '-r', str(hap)); (ev / 'install.txt').write_text(i.stdout + i.stderr)
        assert 'success' in (i.stdout + i.stderr).lower(), i.stdout + i.stderr
        crash_before = set(re.findall(r'(?:js|cpp)crash-%s\S*\.log' % BUNDLE, hd('shell', 'ls /data/log/faultlog/faultlogger').stdout))
        base = hd('shell', 'hilog -x | grep H017X5', timeout=60).stdout
        base_done = len(re.findall(r'H017X5: (DONE|FATAL)', base))      # hilog keeps earlier runs; only a NEW end counts
        s = hd('shell', 'aa start -a EntryAbility -b ' + BUNDLE); (ev / 'start.txt').write_text(s.stdout + s.stderr)
        done = ''
        for tick in range(150):
            time.sleep(1)
            if tick == 45:       # a probe that is not finished after ~45 s is stalled: record process and fault state
                (ev / 'stall-ps.txt').write_text(hd('shell', 'ps -ef | grep -E "h017lab|UID"').stdout)
                (ev / 'stall-faultlog.txt').write_text(hd('shell', 'ls -la /data/log/faultlog/faultlogger 2>&1 | tail -8').stdout)
            done = hd('shell', 'hilog -x | grep -E "H017X5|JSAPP: H0111B|JSAPP: H011A"', timeout=60).stdout
            done = '\n'.join(l for l in done.splitlines() if 'HDC_LOG' not in l)
            if len(re.findall(r'H017X5: (DONE|FATAL)', done)) > base_done:
                break
        done = '\n'.join(l for l in done.splitlines() if 'HDC_LOG' not in l)
        (ev / 'hilog.txt').write_text(done)
        time.sleep(2)
    finally:
        for p, log in procs:
            try:
                os.killpg(os.getpgid(p.pid), signal.SIGTERM); p.wait(timeout=20)
            except Exception:
                pass
            log.close()
        new = sorted(set(re.findall(r'(?:js|cpp)crash-%s\S*\.log' % BUNDLE, hd('shell', 'ls /data/log/faultlog/faultlogger').stdout)) - crash_before) if 'crash_before' in dir() else []
        result['new_crash_logs'] = new
        for n in new:                                             # only the header (reason, error, stack); the log's hilog tail is large
            tmp = ev / ('.' + n)
            hd('file', 'recv', '/data/log/faultlog/faultlogger/' + n, str(tmp))
            if tmp.exists():
                head = tmp.read_text(errors='replace').split('\nHiLog:')[0]
                (ev / (n + '.head.txt')).write_text(head); tmp.unlink()
        u = hd('uninstall', BUNDLE); (ev / 'uninstall.txt').write_text(u.stdout + u.stderr)
        after = hd('shell', 'bm dump -a').stdout
        result['foreign_bundles_after'] = sorted(x.strip() for x in after.split() if x.startswith('org.harmonysync.'))
    logA = (W / 'stA/syncthing.log').read_text(errors='replace')
    logB = (W / 'stB/syncthing.log').read_text(errors='replace')
    (ev / 'syncthing-A.log').write_text(logA)
    (ev / 'syncthing-B.log').write_text(logB)
    lines = [l for l in (ev / 'hilog.txt').read_text().splitlines() if 'H017X5' in l]
    starts = [n for n, l in enumerate(lines) if l.endswith('START')]
    lines = lines[starts[-1]:] if starts else lines                     # only the run that just finished
    (ev / 'hilog-H017X5.txt').write_text('\n'.join(lines) + '\n')
    result['done'] = any(l.endswith('DONE') for l in lines)
    result['judgement'] = judge(lines, logA, logB)
    result['all_pass'] = result['done'] and all(v['pass'] for v in result['judgement'].values())
    result['bundles_unchanged'] = result['foreign_bundles_before'] == [b for b in result['foreign_bundles_after']] or \
        [b for b in result['foreign_bundles_before'] if b != BUNDLE] == [b for b in result['foreign_bundles_after'] if b != BUNDLE]
    (ev / 'result.json').write_text(json.dumps(result, indent=2))
    print('\n'.join(lines))
    print(json.dumps(result, indent=2))
    print('evidence', ev)


if __name__ == '__main__':
    {'prepare': prepare, 'build': build, 'run': run}[sys.argv[1]](sys.argv[2])
