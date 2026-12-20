#!/usr/bin/env python3
"""Exercise real installer with path isolation and simulated systemctl/runuser; not a systemd test."""
import os, pathlib, shutil, subprocess, sys, tempfile, json
P=pathlib.Path(__file__).resolve().parents[1]; OLD=pathlib.Path(sys.argv[1]).resolve()
for scenario in ('upgrade','rollback','keep','invalid_scope','missing_credential','custom_storage'):
 with tempfile.TemporaryDirectory() as d:
  root=pathlib.Path(d); state=root/'var/lib/logcat'; bindir=root/'usr/local/bin'; unit=root/'etc/systemd/system'; systemd=root/'run/systemd/system'; mocks=root/'mocks'; pkg=root/'package'
  for x in (state,bindir,unit,systemd,mocks,pkg/'bin'): x.mkdir(parents=True,exist_ok=True)
  shutil.copy2(OLD,bindir/'logcat');shutil.copy2(P/'logcat.service',unit/'logcat.service');shutil.copy2(P/'logcat.service',pkg/'logcat.service');shutil.copy2(P/'bin/logcat-linux-amd64',pkg/'bin/logcat-linux-amd64')
  for helper in ('logcat-storage','logcat-reset-password'):shutil.copy2(P/helper,pkg/helper)
  subprocess.run([str(OLD),'-state-dir',str(state),'-init'],check=True,stdout=subprocess.DEVNULL)
  if scenario=='invalid_scope':
   rules=json.loads((state/'rules.json').read_text());rules['devices']=[dict(id='waf',name='WAF',ip='192.0.2.31',type='WAF',parser_ids=['waf_example'])];rules['alerts'][0].update(device_id='waf',device_type='IPS');(state/'rules.json').write_text(json.dumps(rules));# Invalid scopes must be rejected on upgrade, including from older releases.
  before={x:(state/x).read_bytes() for x in ('config.json','admin.json','rules.json')}
  dropin=unit/'logcat.service.d'/'90-log-directory.conf'
  if scenario=='custom_storage':
   dropin.parent.mkdir();dropin.write_text('[Unit]\nRequiresMountsFor=/data/logcat/logs\n[Service]\nEnvironment=LOGCAT_LOG_DIR=/data/logcat/logs\nReadWritePaths=/data/logcat/logs\n');dropin_before=dropin.read_bytes()
  if scenario=='missing_credential':(state/'admin.json').unlink()
  oldbin=(bindir/'logcat').read_bytes(); oldunit=(unit/'logcat.service').read_bytes(); (state/'logs'/'history.log').write_text('history')
  script=(P/'install.sh').read_text()
  for x in ('/var/lib/logcat','/usr/local/bin','/etc/systemd/system','/run/systemd/system'):script=script.replace(x,str(root)+x)
  (pkg/'install.sh').write_text(script)
  def mock(name,s):
   f=mocks/name;f.write_text('#!/bin/sh\nset -eu\n'+s);f.chmod(0o755)
  mock('id','if [ "${1:-}" = "-u" ]; then echo 0; else echo "uid=999(logcat)"; fi\n')
  mock('runuser','shift 3\ncmd=$1; shift\nexec "$cmd" -state-dir "$TEST_STATE" "$@"\n')
  # Installer sets ownership in production; only strip ownership flags in this isolated simulation.
  mock('install','''if [ "$1" = -d ] && [ "${4:-}" = -o ]; then mode=$3; shift 7; exec /usr/bin/install -d -m "$mode" "$@"; fi
exec /usr/bin/install "$@"
''')
  mock('systemctl','''case "$1" in
 is-active|is-enabled) exit 0;;
 start) if [ "$SCENARIO" = rollback ] && "$TEST_BIN" -version | grep -q '1.10.0'; then exit 1; fi;;
 stop|disable|enable|daemon-reload|status) :;;
 *) exit 1;;
esac
''')
  env=dict(os.environ,PATH=str(mocks)+':'+os.environ['PATH'],TEST_STATE=str(state),TEST_BIN=str(bindir/'logcat'),SCENARIO=scenario)
  r=subprocess.run(['sh',str(pkg/'install.sh')]+(['--keep-web-bind'] if scenario=='keep' else []),env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
  if scenario in ('rollback','invalid_scope','missing_credential'):
   assert r.returncode!=0 and (bindir/'logcat').read_bytes()==oldbin and (unit/'logcat.service').read_bytes()==oldunit,r.stdout
   assert (state/'config.json').read_bytes()==before['config.json'],r.stdout
  else:
   assert r.returncode==0,r.stdout
   assert '1.10.0' in subprocess.check_output([str(bindir/'logcat'),'-version'],text=True)
   c=json.loads(before['config.json']);
   if scenario!='keep' and c['web_addr']=='127.0.0.1:8080' and not c['tls_cert']:c['web_addr']='0.0.0.0:8080'
   assert json.loads((state/'config.json').read_text())==c,r.stdout
  if scenario=='missing_credential':assert not (state/'admin.json').exists() and '拒绝自动重建' in r.stdout
  else:assert (state/'admin.json').read_bytes()==before['admin.json']
  assert (state/'rules.json').read_bytes()==before['rules.json']
  if scenario=='custom_storage':assert dropin.read_bytes()==dropin_before
  assert (state/'logs'/'history.log').read_text()=='history'
  print('PASS simulated systemctl installer:',scenario,'(credentials/rules/history retained)')
