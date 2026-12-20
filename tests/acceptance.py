#!/usr/bin/env python3
"""Local binary acceptance; pass path to previous v1.2.0 binary for upgrade checks."""
import hashlib, http.cookiejar, json, os, pathlib, re, socket, subprocess, sys, tempfile, time, urllib.request, urllib.parse, urllib.error
P = pathlib.Path(__file__).resolve().parents[1]
NEW = P/'bin/logcat-linux-amd64'
OLD = pathlib.Path(sys.argv[1]).resolve()
def run(binary, state, *args):
    return subprocess.check_output([str(binary), '-state-dir', str(state), *args], text=True)
def passwd(output):
    return re.search(r'初始/重置密码: (\S+)', output)[1]
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def free_port(kind):
    with socket.socket(socket.AF_INET,kind) as s:
        s.bind(('0.0.0.0',0)); return s.getsockname()[1]
# Pick the real non-loopback interface address without sending traffic.
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
    sock.connect(('192.0.2.1', 9)); ip=sock.getsockname()[0]
assert not ip.startswith('127.')
def login(base, p, expected=True):
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    assert '管理员登录' in opener.open(base+'/').read().decode()
    page=opener.open(base+'/login').read().decode()
    csrf=re.search(r'name="csrf" value="([^"]+)"',page)[1]
    body=urllib.parse.urlencode(dict(username='admin',password=p,csrf=csrf)).encode()
    result=opener.open(base+'/login',body).read().decode()
    assert ('运行总览' in result)==expected
    return opener

def smoke(state,p,port,udp):
    proc=subprocess.Popen([str(NEW),'-state-dir',str(state)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    try:
        base=f'http://{ip}:{port}'
        for _ in range(100):
            try:
                with socket.create_connection((ip,port),timeout=.2): break
            except OSError:
                assert proc.poll() is None; time.sleep(.05)
        else: raise AssertionError('startup failed')
        login(base,p+'wrong',False); login(base,p)
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.sendto(b'acceptance UDP marker',(ip,udp))
        for _ in range(50):
            if any(b'acceptance UDP marker' in f.read_bytes() for f in (state/'logs'/'raw').glob('*.log')):break
            time.sleep(.05)
        else: raise AssertionError('UDP marker missing')
    finally:
        proc.terminate(); proc.wait(timeout=40)
        assert proc.returncode==0,proc.stderr.read().decode()
with tempfile.TemporaryDirectory() as d:
    root=pathlib.Path(d); fresh=root/'fresh'; old=root/'old'
    p=passwd(run(NEW,fresh,'-init')); assert re.fullmatch(r'[A-Za-z0-9]{8}',p)
    cfg=fresh/'config.json'; c=json.loads(cfg.read_text()); assert c['web_addr']=='0.0.0.0:8080'; assert not c['push_enabled']
    assert run(NEW,fresh,'-web-address').strip()=='http://0.0.0.0:8080'
    # Use an available port because this sandbox may already reserve 8080.
    port=free_port(socket.SOCK_STREAM); c['web_addr']=f'0.0.0.0:{port}'
    c['udp_port']=free_port(socket.SOCK_DGRAM);cfg.write_text(json.dumps(c));smoke(fresh,p,port,c['udp_port'])
    print('PASS fresh init: 8-character password, default config port 8080, available test port non-loopback HTTP login, wrong password rejected, UDP, SIGTERM')
    q=passwd(run(NEW,fresh,'-reset-password'));assert re.fullmatch(r'[A-Za-z0-9]{8}',q) and q!=p;smoke(fresh,q,port,c['udp_port'])
    print('PASS reset: 8-character password usable for actual login')
    oldp=passwd(run(OLD,old,'-init')); cfg=old/'config.json'; c=json.loads(cfg.read_text()); assert c['web_addr'] in ('127.0.0.1:8080','0.0.0.0:8080');c['cpu_alert_threshold']=71;c['udp_port']=free_port(socket.SOCK_DGRAM);cfg.write_text(json.dumps(c));
    hashes={x:digest(old/x) for x in ('admin.json','rules.json')};run(NEW,old,'-init');run(NEW,old,'-migrate-web-bind');run(NEW,old,'-check-config')
    c['web_addr']='0.0.0.0:8080';assert json.loads(cfg.read_text())==c;assert all(digest(old/x)==v for x,v in hashes.items());c['web_addr']=f'0.0.0.0:{port}';cfg.write_text(json.dumps(c));smoke(old,oldp,port,c['udp_port'])
    print('PASS actual old data migration: legacy bind migrated if applicable, prior password login and rules retained')
