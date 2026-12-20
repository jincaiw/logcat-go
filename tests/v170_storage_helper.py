#!/usr/bin/env python3
"""Isolated real file/config migration with MOCKED systemctl, mount and ownership."""
import json,os,pathlib,subprocess,tempfile
P=pathlib.Path(__file__).resolve().parents[1];B=P/'bin/logcat-linux-amd64'
with tempfile.TemporaryDirectory(prefix='logcat-storage-test-',dir=P.parent) as d:
 root=pathlib.Path(d);state=root/'state';unit=root/'unit';bindir=root/'bin';mocks=root/'mocks';ext=root/'ext'
 for p in (unit,bindir,mocks,ext):p.mkdir()
 subprocess.check_call([str(B),'-state-dir',str(state),'-init'],stdout=subprocess.DEVNULL)
 cfg=state/'config.json';c=json.loads(cfg.read_text());c['log_dir']=str(ext);cfg.write_text(json.dumps(c));(ext/'history.log').write_text('history')
 cred=(state/'admin.json').read_bytes();(bindir/'logcat').write_text(f'#!/bin/sh\nexec "{B}" -state-dir "{state}" "$@"\n');(bindir/'logcat').chmod(0o755)
 script=(P/'logcat-storage').read_text().replace('/var/lib/logcat',str(state)).replace('/etc/systemd/system/logcat.service.d',str(unit)).replace('/usr/local/bin/logcat',str(bindir/'logcat'));sp=root/'storage.sh';sp.write_text(script)
 def mock(n,s):
  f=mocks/n;f.write_text('#!/bin/sh\nset -eu\n'+s);f.chmod(0o755)
 mock('id','echo 0')
 mock('runuser','shift 3; exec "$@"')
 mock('install','if [ "$1" = -d ]; then shift 7; exec /usr/bin/install -d -m 0700 "$@"; fi; exec /usr/bin/install "$@"')
 mock('findmnt','printf "%s\\n" "$MOCK_MOUNT"')
 mock('mountpoint','[ "$MOUNT_OK" = 1 ]')
 mock('systemctl','case "$1" in start) if [ "$FAIL_START" = 1 ] && grep -q "$FAIL_TARGET" "$CONF" 2>/dev/null; then exit 1; fi;; is-active|stop|daemon-reload) :;; *) exit 1;; esac')
 conf=unit/'90-log-directory.conf';dest=root/'dest';dest2=root/'dest2'
 env=dict(os.environ,PATH=str(mocks)+':'+os.environ['PATH'],MOCK_MOUNT=str(root),MOUNT_OK='1',FAIL_START='0',FAIL_TARGET=str(dest2),CONF=str(conf))
 def run(*args,**over):return subprocess.run(['sh',str(sp),*map(str,args)],env=dict(env,**over),capture_output=True,text=True)
 assert run('--show').stdout.strip()==str(ext)
 res=run(dest,'--require-mount',root);assert res.returncode==0,res.stdout+res.stderr
 assert (dest/'history.log').read_text()=='history' and (ext/'history.log').exists()
 assert 'log_dir' not in json.loads(cfg.read_text()) and run('--show').stdout.strip()==str(dest)
 before=cfg.read_bytes();old=conf.read_bytes()
 res=run(dest2,FAIL_START='1');assert res.returncode!=0 and conf.read_bytes()==old and cfg.read_bytes()==before,res.stdout+res.stderr
 res=run(root/'dest3','--require-mount',root,MOUNT_OK='0');assert res.returncode!=0 and not (root/'dest3').exists()
 assert (state/'admin.json').read_bytes()==cred
 print('PASS storage helper with mocked systemctl/mount: reads Web override, copies history, clears override, verifies configured path, startup failure rolls back config/drop-in, mount rejection, credentials unchanged')
