#!/usr/bin/env python3
"""Run against isolated old/new binaries, real Chromium; never contacts production."""
import json, os, pathlib, re, socket, subprocess, sys, tempfile, time, datetime
from playwright.sync_api import sync_playwright
P=pathlib.Path(__file__).resolve().parents[1]; B=P/'bin/logcat-linux-amd64'; OLD=pathlib.Path(sys.argv[1]).resolve()
def free(kind):
 with socket.socket(socket.AF_INET,kind) as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def cmd(b,state,*args):return subprocess.check_output([str(b),'-state-dir',str(state),*args],text=True)
with tempfile.TemporaryDirectory() as temp:
 root=pathlib.Path(temp).resolve();state=root/'state';external=root/'external';external.mkdir()
 pw=re.search(r'初始/重置密码: (\S+)',cmd(OLD,state,'-init'))[1];assert len(pw)==8
 cred=(state/'admin.json').read_bytes();cfg=state/'config.json';c=json.loads(cfg.read_text());wp=free(socket.SOCK_STREAM);up=free(socket.SOCK_DGRAM)
 c.update(web_addr=f'127.0.0.1:{wp}',udp_port=up,max_connections=2,log_max_bytes=1024,push_enabled=False,legacy_source_ips=['127.0.0.1']);cfg.write_text(json.dumps(c))
 rs=state/'rules.json';r=json.loads(rs.read_text());r['parsers'][0]['enabled']=True;r['alerts'][0]['enabled']=True
 r['devices']=[dict(id=f'waf{i}',name=f'WAF-{i}',ip=f'192.0.2.{30+i}',type='WAF',vendor='Demo',model='A' if i<3 else 'B',parser_ids=['waf_example']) for i in (1,2,3)]
 rs.write_text(json.dumps(r));oldrules=rs.read_bytes();cmd(B,state,'-check-config');assert rs.read_bytes()==oldrules and (state/'admin.json').read_bytes()==cred
 base=f'http://127.0.0.1:{wp}'
 def run():
  proc=subprocess.Popen([str(B),'-state-dir',str(state)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  for _ in range(200):
   if proc.poll() is not None:raise AssertionError('failed to start')
   try:
    with socket.create_connection(('127.0.0.1',wp),timeout=.2):return proc
   except OSError:time.sleep(.03)
  raise AssertionError('startup timeout')
 def stop(proc):proc.terminate();assert proc.wait(timeout=40)==0
 process=run()
 try:
  with sync_playwright() as p:
   browser=p.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),headless=True,args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
   pg=browser.new_page(viewport={'width':1440,'height':1000});errors=[];pg.on('pageerror',lambda e:errors.append(str(e)))
   def go(path):pg.goto(base+path,wait_until='domcontentloaded')
   def login():
    go('/login');pg.locator('[name=username]').fill('admin');pg.locator('[name=password]').fill(pw);pg.get_by_role('button',name='登录',exact=True).click();assert pg.locator('h1').inner_text()=='运行总览'
   def snap(name):pg.screenshot(path=str(P/'acceptance/screenshots'/f'{name}.png'),full_page=True)
   def save():
    pg.locator('#entity-editor').get_by_role('button',name='保存').click();assert '规则保存成功' in pg.locator('.message').inner_text()
   login()
   for path,title in {'/':'运行总览','/input':'设备接入','/parsers':'解析管理','/rules':'样本测试','/alerts':'告警管理','/notifications':'通知管理','/logs':'日志查看','/config':'系统设置','/account':'账号安全'}.items():
    go(path);assert pg.locator('h1').inner_text()==title
    snap('page-'+(path.strip('/') or 'dashboard'))
   print('PASS browser login using old credentials; nine page routes')
   go('/parsers');assert not pg.get_by_text('旧版内置解析器兼容设置',exact=True).count() and not pg.locator('textarea[name=part]').count();snap('01-parsers')
   go('/parsers?edit=edit&id=ips');assert pg.locator('[name=source_ips]').input_value()=='127.0.0.1';pg.locator('.pipeline-step:has(option[value=header]:checked) [data-param=arg]').fill('vendor=ips');snap('02-builtin-editor');save()
   assert json.loads(rs.read_text())['builtin_adapters'][1]['rule']['steps'][1]['arg']=='vendor=ips';print('PASS builtin edit and inherited source scope; obsolete JSON controls removed')
   go('/notifications?edit=new');pg.locator('[name=id]').fill('model_a');pg.locator('[name=title]').fill('A {{.device_name}}');pg.locator('[name=content]').fill('型号 {{.device_model}} / {{.event_name}}');save()
   go('/notifications?edit=new');pg.locator('[name=id]').fill('model_b');pg.locator('[name=title]').fill('B {{.device_name}}');pg.locator('[name=content]').fill('不同模板 {{.device_model}}');save()
   for model,tid in [('A','model_a'),('B','model_b')]:
    go('/notifications?tab=models');row=pg.get_by_role('row').filter(has=pg.get_by_text(model,exact=True));row.locator('select').select_option(tid);row.get_by_role('button',name='保存',exact=True).click();assert '保存成功' in pg.locator('.message').inner_text()
   snap('03-notifications')
   for i in (1,2,3):
    go('/rules');pg.locator('[name=device]').select_option(f'waf{i}');pg.locator('[name=parser]').select_option('waf_example');pg.locator('[name=sample]').fill((P/'examples/waf-json-demo.log').read_text());pg.get_by_role('button',name='仅测试，不推送').click();assert '测试完成' in pg.locator('.message').inner_text();assert pg.get_by_text(('A' if i<3 else 'B')+f' WAF-{i}',exact=True).count();assert pg.get_by_text('解析字段',exact=True).count()
   snap('04-sample-result');print('PASS actual browser template creation, model binding and 3 sample previews (2 models, same parser)')
   # Generate historical multi-page file and validate navigation; then generate real UDP rotation.
   date='2020-01-01';lp=state/'logs'/f'{date}.log';lp.write_text(''.join(f'line-{i:03d}\n' for i in range(250)))
   go('/logs?kind=raw&date='+date);assert 'line-249' in pg.locator('#logs pre').inner_text() and 'line-149' not in pg.locator('#logs pre').inner_text()
   pg.get_by_role('link',name='更早一页').click();assert 'line-149' in pg.locator('#logs pre').inner_text();pg.get_by_role('link',name='更新一页').click();assert 'line-249' in pg.locator('#logs pre').inner_text();snap('05-logs-pagination')
   with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    for i in range(40):s.sendto((f'ROTATE-{i:02d}-'+'x'*160).encode(),('127.0.0.1',up));time.sleep(.005)
   today=datetime.date.today().isoformat()
   for _ in range(100):
    files=list((state/'logs'/'raw').glob(today+'.log*'));content=''.join(x.read_text() for x in files)
    if len(files)>1 and all(f'ROTATE-{i:02d}-' in content for i in range(40)):break
    time.sleep(.05)
   else:raise AssertionError('rotation or data loss')
   go('/logs?kind=raw');assert pg.locator('[name=file]').locator('option').count()>1;pg.locator('[name=file]').select_option(files[-1].name);pg.get_by_role('button',name='查看',exact=True).click();assert 'ROTATE-' in pg.locator('#logs pre').inner_text()
   print('PASS 250-line bidirectional pagination, generated 40/40 UDP logs across rotated files')
   go('/config');pg.locator('[name=log_dir]').fill('/etc');pg.get_by_role('button',name='保存').click();assert '保存失败' in pg.locator('.message').inner_text()
   pg.locator('[name=log_dir]').fill(str(external));pg.get_by_role('button',name='保存').click();assert '保存成功' in pg.locator('.message').inner_text();snap('06-settings');assert json.loads(cfg.read_text())['log_dir']==str(external)
   stop(process);process=run();login();go('/config');assert str(external) in pg.locator('main').inner_text()
   with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.sendto(b'NEW-PATH-MARKER',('127.0.0.1',up))
   for _ in range(100):
    if any(b'NEW-PATH-MARKER' in x.read_bytes() for x in (external/'raw').glob('*.log*')):break
    time.sleep(.05)
   else:raise AssertionError('new path did not receive')
   go('/logs?kind=raw');assert 'NEW-PATH-MARKER' in pg.locator('#logs pre').inner_text();assert (state/'admin.json').read_bytes()==cred and lp.exists();assert not errors,errors
   print('PASS Web path validation, save, actual restart, new UDP directory and old credentials/history retained')
   pg.set_viewport_size({'width':390,'height':844})
   for path in ['/parsers','/notifications','/logs','/config','/rules']:
    go(path);assert pg.evaluate('document.documentElement.scrollWidth <= innerWidth + 1'),path
    snap('mobile-'+path[1:])
   print('PASS mobile viewport 390px on five changed pages; no horizontal page overflow')
   browser.close()
 finally:
  if process.poll() is None:stop(process)
