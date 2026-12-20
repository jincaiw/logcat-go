#!/usr/bin/env python3
"""Real Chromium and release binary: delete workflow on all four pages, blockers, backups, restart."""
import copy, json, os, pathlib, re, socket, subprocess, sys, tempfile, time
from playwright.sync_api import sync_playwright
P=pathlib.Path(__file__).resolve().parents[1]; B=P/'bin/logcat-linux-amd64'; OLD=pathlib.Path(sys.argv[1]).resolve()
shots=P/'acceptance175/screenshots';shots.mkdir(parents=True,exist_ok=True)
def free(kind):
 with socket.socket(socket.AF_INET,kind) as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def cmd(b,state,*args):return subprocess.check_output([str(b),'-state-dir',str(state),*args],text=True)
with tempfile.TemporaryDirectory() as d:
 state=pathlib.Path(d)/'state';pw=re.search(r'初始/重置密码: (\S+)',cmd(OLD,state,'-init'))[1]
 rp=state/'rules.json';cfg=state/'config.json';cred=(state/'admin.json').read_bytes()
 wp=free(socket.SOCK_STREAM);up=free(socket.SOCK_DGRAM);c=json.loads(cfg.read_text());c.update(web_addr=f'127.0.0.1:{wp}',udp_port=up,push_enabled=False,sendwbg_url='https://example.test/notify',url_redirect='https://example.test',notes_ids=['demo-recipient']);cfg.write_text(json.dumps(c));config=cfg.read_bytes()
 r=json.loads(rp.read_text());p=copy.deepcopy(r['parsers'][0]);p.update(id='eval_parser',enabled=True,source_ips=[]);r['parsers'].append(p)
 t=copy.deepcopy(r['templates'][0]);t.update(id='eval_template',title='示例型号告警 {{.event_name}}');r['templates'].append(t)
 r['templates'].append(dict(id='standard_event',title='通用模板 {{.event_name}}',content='{{.event_name}}'))
 a=copy.deepcopy(r['alerts'][0]);a.update(id='eval_alert',parser_id='eval_parser',template_id='eval_template',device_id='eval_device',enabled=False);r['alerts'].append(a)
 r['devices']=[dict(id='eval_device',name='示例 WAF 设备',ip='192.0.2.31',type='WAF',vendor='Demo',model='M1',group='demo',parser_ids=['eval_parser'])]
 r['model_templates']=[dict(type='WAF',vendor='Demo',model='M1',template_id='eval_template')]
 rp.write_text(json.dumps(r,ensure_ascii=False));before=rp.read_bytes()
 assert cmd(B,state,'-check-config') and before==rp.read_bytes()
 raw=state/'logs'/'2020-01-01.log';raw.write_text('synthetic historical log\n')
 def launch():
  proc=subprocess.Popen([str(B),'-state-dir',str(state)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  for _ in range(100):
   try:
    with socket.create_connection(('127.0.0.1',wp),timeout=.2):return proc
   except OSError:time.sleep(.05)
  proc.terminate();raise AssertionError('launch failed')
 proc=launch()
 try:
  with sync_playwright() as pl:
   br=pl.chromium.launch(executable_path=os.environ['CHROMIUM_PATH'],headless=True,args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
   pg=br.new_page(viewport={'width':1366,'height':907},locale='zh-CN');errors=[];pg.on('pageerror',lambda e:errors.append(str(e)))
   def go(path):pg.goto(f'http://127.0.0.1:{wp}'+path,wait_until='domcontentloaded')
   def login():
    go('/login');pg.locator('[name=username]').fill('admin');pg.locator('[name=password]').fill(pw);pg.get_by_role('button',name='登录',exact=True).click()
    assert '运行总览' in pg.title()
   def shot(name):
    assert pg.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
    pg.screenshot(path=str(shots/(name+'.png')),full_page=True)
   def row(id):return pg.locator('tr').filter(has=pg.locator('td').get_by_text(id,exact=True)).first
   def delete(path,id):
    go(path+'?tab=templates' if path=='/notifications' else path);ln=pg.locator(f'a[href="{path}?delete={id}"]').first;assert ln.is_visible();ln.click()
    assert pg.locator('#delete-panel').is_visible()
   def panel():return pg.locator('#delete-panel')
   def check_block(*ids):
    h=panel().inner_text();assert '暂不能删除' in h and all(i in h for i in ids),h
    assert panel().get_by_role('button',name='确认删除',exact=True).count()==0
   def confirm(name='确认删除'):
    panel().get_by_role('button',name=name,exact=True).click()
    assert ('删除成功' if name=='确认删除' else '解除绑定成功') in pg.locator('.message').inner_text()
   login()
   for path,id,label in [('/input','eval_device','input'),('/parsers','eval_parser','parsers'),('/alerts','eval_alert','alerts'),('/notifications','eval_template','notifications')]:
    go(path+'?tab=templates' if path=='/notifications' else path);assert pg.locator(f'a[href="{path}?delete={id}"]').first.is_visible();shot(label)
   assert pg.locator('a[href="/notifications?delete=standard_event"]').count()==0
   delete('/input','eval_device');check_block('eval_alert','eval_parser');assert panel().get_by_role('link',name='处理关联').count()==2;shot('blocked-device')
   delete('/parsers','eval_parser');check_block('eval_device','eval_alert')
   delete('/notifications','eval_template');check_block('eval_alert','型号绑定')
   go('/parsers?delete=ips');assert '不可删除' in panel().inner_text() and not panel().locator('form').count()
   go('/alerts?delete=legacy:ips');assert '不可删除' in panel().inner_text()
   go('/notifications?delete=standard_event');assert '不可删除' in panel().inner_text()
   delete('/alerts','eval_alert');assert '关联检查通过' in panel().inner_text();shot('confirm-delete')
   panel().get_by_role('link',name='取消',exact=True).click();assert pg.locator('a[href="/alerts?delete=eval_alert"]').is_visible() and rp.read_bytes()==before
   delete('/alerts','eval_alert');confirm();assert pg.locator('a[href="/alerts?delete=eval_alert"]').count()==0
   delete('/input','eval_device');check_block('eval_parser')
   panel().get_by_role('link',name='处理关联').click();assert pg.locator('#entity-editor').is_visible()
   go('/parsers');pg.locator('tr').filter(has=pg.locator('a[href="/parsers?delete=eval_parser"]')).get_by_role('button',name='停用',exact=True).click()
   assert not next(x for x in json.loads(rp.read_text())['parsers'] if x['id']=='eval_parser')['enabled']
   delete('/input','eval_device');assert '不停止 UDP 接收' in panel().inner_text();pg.set_viewport_size({'width':390,'height':844});shot('mobile');confirm();pg.set_viewport_size({'width':1366,'height':907})
   assert not json.loads(rp.read_text()).get('devices')
   delete('/parsers','eval_parser');confirm();assert not any(x['id']=='eval_parser' for x in json.loads(rp.read_text())['parsers'])
   delete('/notifications','eval_template');check_block('型号绑定','0 台设备');panel().get_by_role('link',name='处理关联').click();assert '0 台' in panel().inner_text();shot('unbind')
   panel().get_by_role('link',name='取消',exact=True).click()
   form=pg.locator('form.model-bind').filter(has=pg.locator('a[href*="unbind="]')).first
   assert form.count()==1
   form.locator('select').select_option('');form.get_by_role('button',name='保存',exact=True).click();assert panel().get_by_role('button',name='确认解除绑定').is_visible()
   panel().get_by_role('link',name='取消',exact=True).click()
   pg.get_by_role('link',name='解除绑定',exact=True).click();confirm('确认解除绑定')
   delete('/notifications','eval_template');confirm();assert not any(x['id']=='eval_template' for x in json.loads(rp.read_text())['templates'])
   delete('/alerts','logcat_safeline_high');confirm()
   assert len(list(state.glob('rules.json.delete-backup.*')))==3
   for b in state.glob('rules.json.delete-backup.*'):assert b.stat().st_mode & 0o777==0o600 and json.loads(b.read_text())
   assert cred==(state/'admin.json').read_bytes() and config==cfg.read_bytes() and raw.read_text()=='synthetic historical log\n' and not errors,errors
   proc.terminate();proc.wait(timeout=30);proc=launch();login()
   go('/alerts');assert pg.locator('a[href="/alerts?delete=logcat_safeline_high"]').count()==0, 'deleted preset resurrected'
   for path,id in [('/input','eval_device'),('/parsers','eval_parser'),('/alerts','eval_alert'),('/notifications','eval_template')]:
    go(path+'?tab=templates' if path=='/notifications' else path);assert pg.locator(f'a[href="{path}?delete={id}"]').count()==0
   br.close()
  print('PASS real browser four direct list delete controls; all four custom CRUD deletes; blocked dependencies with process links; orphan parser prevention; protected adapter/policy/template; cancellation; model unbinding including zero devices and blank dropdown confirmation; preset remains deleted after restart; 3 backups 0600; raw history/config/password preserved; mobile 390px no outer overflow; no JS errors')
 finally:
  if proc.poll() is None:proc.terminate();proc.wait(timeout=30)
