#!/usr/bin/env python3
"""Real AMD64 processes, HTTP and UDP; isolated migration utility with simulated systemctl."""
import http.cookiejar, json, os, pathlib, re, shutil, socket, subprocess, tempfile, time, urllib.parse, urllib.request
P=pathlib.Path(__file__).resolve().parents[1]; B=P/'bin/logcat-linux-amd64'; OLD=None
import sys
if len(sys.argv)!=2: raise SystemExit('usage: storage_acceptance.py /path/to/v1.6.0-binary')
OLD=pathlib.Path(sys.argv[1]).resolve()
def cmd(b,state,*args,**kw):return subprocess.check_output([str(b),'-state-dir',str(state),*args],text=True,**kw)
def free(kind):
 with socket.socket(socket.AF_INET,kind) as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def wait(fn):
 for _ in range(150):
  if fn():return
  time.sleep(.05)
 raise AssertionError('timeout')
with tempfile.TemporaryDirectory() as tmp:
 root=pathlib.Path(tmp); state=root/'state'; ext=root/'external'; ext.mkdir(); pw=re.search(r'初始/重置密码: (\S+)',cmd(OLD,state,'-init'))[1]; cred=(state/'admin.json').read_bytes()
 c=json.loads((state/'config.json').read_text());wp=free(socket.SOCK_STREAM);up=free(socket.SOCK_DGRAM);c.update(web_addr=f'127.0.0.1:{wp}',udp_port=up,push_enabled=False);(state/'config.json').write_text(json.dumps(c)); base=f'http://127.0.0.1:{wp}'
 def run(b,env=None):
  p=subprocess.Popen([str(b),'-state-dir',str(state)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
  def ready():
   if p.poll() is not None:raise AssertionError(p.stderr.read().decode())
   try:
    with socket.create_connection(('127.0.0.1',wp),timeout=.2):return True
   except OSError:return False
  wait(ready);return p
 def stop(p):p.terminate();assert p.wait(timeout=35)==0
 def login(u,password):
  op=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
  page=op.open(base+'/login').read().decode(); csrf=re.search(r'name="csrf" value="([^"]+)"',page)[1]; r=op.open(base+'/login',urllib.parse.urlencode(dict(csrf=csrf,username=u,password=password)).encode()); return op,r.url,r.read().decode()
 def send(txt):
  with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.sendto(txt.encode(),('127.0.0.1',up))
 p=run(OLD)
 try:
  op,url,html=login('admin',pw);assert url==base+'/'
  page=op.open(base+'/account').read().decode(); csrf=re.search(r'name="csrf" value="([^"]+)"',page)[1]; new='Abc12345'; user='operator'; op.open(base+'/password',urllib.parse.urlencode(dict(csrf=csrf,username=user,old=pw,password=new,confirm=new)).encode()).read(); assert login(user,new)[1]==base+'/'
 finally:stop(p)
 before=(state/'admin.json').read_bytes(); assert before!=cred
 env=dict(os.environ,LOGCAT_LOG_DIR=str(ext)); assert cmd(B,state,'-log-directory',env=env).strip()==str(ext); assert cmd(B,state,'-admin-name').strip()==user
 p=run(B,env)
 try:
  op,url,html=login(user,new);assert url==base+'/' and (state/'admin.json').read_bytes()==before
  assert str(ext) in op.open(base+'/config').read().decode();send('STORAGE-EXTERNAL-TEST');wait(lambda:any(b'STORAGE-EXTERNAL-TEST' in f.read_bytes() for f in (ext/'raw').glob('*.log'))); assert not any(b'STORAGE-EXTERNAL-TEST' in f.read_bytes() for f in (state/'logs'/'raw').glob('*.log'));assert 'STORAGE-EXTERNAL-TEST' in op.open(base+'/logs?kind=raw').read().decode(); assert list((ext/'service').glob('logcat-*.log'))
  print('PASS actual v1.6.0 manually changed username/password -> v1.6.1 login, credential bytes unchanged; external UDP storage and Web log view')
  for i in range(5):
   _,url,html=login(user,'wrong');assert url.endswith('/login') and '用户名或密码错误' in html and 'value="operator"' in html
  _,url,html=login(user,new);assert url.endswith('/login') and '尝试过于频繁' in html
  print('PASS credential failure vs rate-limit message; entered username retained')
 finally:stop(p)
 newpw=re.search(r'初始/重置密码: (\S+)',cmd(B,state,'-reset-password'))[1];assert len(newpw)==8 and cmd(B,state,'-admin-name').strip()==user
 p=run(B,env)
 try:assert login(user,newpw)[1]==base+'/' and login(user,new)[1].endswith('/login')
 finally:stop(p)
 bad=root/'file';bad.write_text('not a directory');r=subprocess.run([str(B),'-state-dir',str(state),'-log-dir',str(bad)],capture_output=True,timeout=5);assert r.returncode!=0 and '日志目录不可写' in r.stderr.decode()
 print('PASS explicit reset preserves username and accepts new 8-character password; invalid directory fails closed')
# Script isolation: real copy and diff; simulated systemctl/mountpoint/runuser/ownership.
with tempfile.TemporaryDirectory(prefix='lc-storage-',dir='/mnt/data') as tmp:
 root=pathlib.Path(tmp);state=root/'state';unit=root/'unit';bindir=root/'bin';mocks=root/'mocks';
 for d in (state/'logs',unit,bindir,mocks):d.mkdir(parents=True,exist_ok=True)
 (bindir/'logcat').touch();(state/'logs'/'history.log').write_text('historical bytes');(state/'admin.json').write_text('unchanged credential marker');(state/'config.json').write_text('unchanged config marker');
 script=(P/'logcat-storage').read_text().replace('/var/lib/logcat',str(state)).replace('/etc/systemd/system/logcat.service.d',str(unit)).replace('/usr/local/bin/logcat',str(bindir/'logcat'))
 sp=root/'storage.sh';sp.write_text(script)
 def mock(n,s):
  f=mocks/n;f.write_text('#!/bin/sh\nset -eu\n'+s);f.chmod(0o755)
 mock('id','echo 0\n');mock('runuser','shift 3; exec "$@"\n');mock('install','if [ "$1" = -d ]; then shift 7; exec /usr/bin/install -d -m 0700 "$@"; fi; exec /usr/bin/install "$@"\n');mock('findmnt','printf "%s\\n" "$MOCK_MOUNT"\n');mock('mountpoint','[ "$MOUNT_OK" = 1 ]\n');mock('systemctl','case "$1" in start) if [ "$FAIL_START" = 1 ] && grep -q "$FAIL_TARGET" "$CONF" 2>/dev/null; then exit 1; fi;; is-active|stop|daemon-reload) :;; *) exit 1;; esac\n')
 conf=unit/'90-log-directory.conf'; dest=root/'data'/'logs';dest2=root/'data2'/'logs'; env=dict(os.environ,PATH=str(mocks)+':'+os.environ['PATH'],MOCK_MOUNT=str(root),MOUNT_OK='1',FAIL_START='0',FAIL_TARGET=str(dest2),CONF=str(conf))
 def call(*args,**over):return subprocess.run(['sh',str(sp),*map(str,args)],env=dict(env,**over),capture_output=True,text=True)
 r=call(dest,'--require-mount',root);assert r.returncode==0,r.stdout+r.stderr;assert (dest/'history.log').read_text()=='historical bytes';assert (state/'logs'/'history.log').exists();assert f'Environment=LOGCAT_LOG_DIR={dest}' in conf.read_text() and f'AssertPathIsMountPoint={root}' in conf.read_text();assert call('--show').stdout.strip()==str(dest)
 old=conf.read_bytes();r=call(dest2,FAIL_START='1');assert r.returncode!=0 and conf.read_bytes()==old and (dest/'history.log').exists(),r.stdout+r.stderr
 r=call(root/'data3'/'logs','--require-mount',root,MOUNT_OK='0');assert r.returncode!=0 and not (root/'data3').exists()
 nonempty=root/'nonempty';nonempty.mkdir();(nonempty/'existing').touch();assert call(nonempty).returncode!=0;assert conf.read_bytes()==old
 assert (state/'admin.json').read_text()=='unchanged credential marker' and (state/'config.json').read_text()=='unchanged config marker'
 print('PASS isolated storage utility: copy/compare, mount guard, nonempty rejection, systemctl startup failure rollback, original data and credentials unchanged')
