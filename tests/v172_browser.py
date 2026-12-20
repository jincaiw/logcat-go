#!/usr/bin/env python3
"""Browser acceptance of built-in policy migration/edit, synthetic samples and real mock UDP/HTTP."""
import json, os, pathlib, re, socket, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler,HTTPServer
from playwright.sync_api import sync_playwright
P=pathlib.Path(__file__).resolve().parents[1]; B=P/'bin/logcat-linux-amd64'; OLD=pathlib.Path(sys.argv[1]).resolve()
shots=P/'acceptance/screenshots';shots.mkdir(exist_ok=True,parents=True)
received=[]
class Mock(BaseHTTPRequestHandler):
 def do_POST(self):
  received.append(json.loads(self.rfile.read(int(self.headers['Content-Length']))));self.send_response(200);self.end_headers();self.wfile.write(b'{"status":"ok"}')
 def log_message(self,*args):pass
server=HTTPServer(('127.0.0.1',0),Mock);threading.Thread(target=server.serve_forever,daemon=True).start()
def free(kind):
 with socket.socket(socket.AF_INET,kind) as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def cmd(b,state,*args):
 return subprocess.check_output([str(b),'-state-dir',str(state),*args],text=True)
ips='<5>time=2026-12-16 12:00:00;device_type=IPS;manufacturers=nsfocus;log_type=ips;danger_degree=2;event=[123]Synthetic IPS;src_addr=192.0.2.1;dst_addr=192.0.2.2;src_port=1234;dst_port=443;proto=TCP;breaking_sighn=0;last_count=3'
sky='<158>Dec 14 17:10:43 skyeye SyslogClient[1]: 2026-12-14 17:10:43|!192.0.2.12|!alarm|!{"hazard_rating":"高危","_origin":{"rule_name":"Synthetic SkyEye","sip":"192.0.2.1","dip":"192.0.2.2"},"unfinished":"'
sky+='x'*(2048-len(sky.encode()))
behavior='<158>Dec 14 17:10:43 skyeye SyslogClient[1]: 2026-12-14 17:10:43|!192.0.2.12|!brute_crack|!{"sip":"192.0.2.1","dip":"192.0.2.2","ret":"暴破成功","count":5}'
with tempfile.TemporaryDirectory() as d:
 state=pathlib.Path(d)/'state';pw=re.search(r'初始/重置密码: (\S+)',cmd(OLD,state,'-init'))[1]
 cfg=state/'config.json';rp=state/'rules.json';before=(state/'admin.json').read_bytes();rules=rp.read_bytes()
 wp=free(socket.SOCK_STREAM);up=free(socket.SOCK_DGRAM);c=json.loads(cfg.read_text());c.update(web_addr=f'127.0.0.1:{wp}',udp_port=up,max_connections=2,push_enabled=True,sendwbg_url=f'http://127.0.0.1:{server.server_port}',notes_ids=['test'],retry_count=1,legacy_source_ips=['127.0.0.1'],ips_min_danger_degree=2,exclude_keywords=['MigrationFilter'],md5_limit=12)
 cfg.write_text(json.dumps(c));config=cfg.read_bytes();cmd(B,state,'-check-config');assert rules==rp.read_bytes() and config==cfg.read_bytes()
 p=subprocess.Popen([str(B),'-state-dir',str(state)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 try:
  for _ in range(100):
   try:
    with socket.create_connection(('127.0.0.1',wp),timeout=.2):break
   except OSError:time.sleep(.05)
  else:raise AssertionError('start timeout')
  with sync_playwright() as pl:
   br=pl.chromium.launch(executable_path=os.environ['CHROMIUM_PATH'],headless=True,args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
   pg=br.new_page(viewport={'width':1440,'height':1000});errors=[];pg.on('pageerror',lambda e:errors.append(str(e)))
   def go(path):pg.goto(f'http://127.0.0.1:{wp}'+path,wait_until='domcontentloaded')
   def shot(name):pg.screenshot(path=str(shots/(name+'.png')),full_page=True)
   def field(k):return pg.locator('#entity-editor [name='+k+']')
   def save():
    pg.locator('#entity-editor').get_by_role('button',name='保存').click()
    assert '规则保存成功' in pg.locator('.message').inner_text(),pg.locator('.message').inner_text()
   def preview(parser,sample):
    go('/rules');pg.locator('[name=source]').fill('127.0.0.1');pg.locator('[name=parser]').select_option(parser);pg.locator('[name=sample]').fill(sample);pg.get_by_role('button',name='仅测试，不推送').click()
    return pg.locator('#sample-test').inner_text()
   go('/login');pg.locator('[name=username]').fill('admin');pg.locator('[name=password]').fill(pw);pg.get_by_role('button',name='登录',exact=True).click()
   for page in ['/','/input','/parsers','/rules','/alerts','/notifications','/logs','/config','/account']:
    go(page);assert pg.locator('h1').count()==1;assert pg.evaluate('document.documentElement.scrollWidth <= innerWidth+1')
    shot('172-page-'+(page.strip('/') or 'dashboard'))
   go('/alerts');assert '旧版内置告警阈值' not in pg.locator('main').inner_text() and '高级告警规则 JSON' not in pg.locator('main').inner_text()
   go('/alerts?edit=edit&id=legacy:ips');assert field('ips_min').input_value()=='2' and field('dedup_limit').input_value()=='12' and field('exclude_keywords').input_value()=='MigrationFilter';assert not pg.get_by_text('删除此项（需确认）').count()
   field('ips_min').fill('3');field('route_default').select_option('logcat_ips_event');shot('172-ips-policy-edit');save()
   assert 'Synthetic IPS' in preview('ips',ips) and 'IPS 告警[中危]' not in pg.locator('#sample-test').inner_text()
   go('/alerts?edit=edit&id=legacy:ips');field('ips_min').fill('2');save()
   assert 'IPS 告警[中危]' in preview('ips',ips);shot('172-ips-preview')
   assert '部分解析（报文截断）' in preview('skyeye',sky) and '[部分解析]' not in pg.locator('#sample-test').inner_text();shot('172-skyeye-partial-blocked')
   go('/alerts?edit=edit&id=legacy:skyeye');pg.locator('#entity-editor details.notify-group summary').click();field('allow_partial').select_option('true');field('route_default').select_option('logcat_skyeye_event');shot('172-skyeye-policy-edit');save()
   assert '[部分解析]' in preview('skyeye',sky);shot('172-skyeye-partial-optin')
   assert '未匹配' in preview('skyeye',behavior) and '安全行为：暴力破解' not in pg.locator('#sample-test').inner_text()
   go('/alerts?edit=edit&id=logcat_skyeye_brute_success');field('enabled').select_option('true');save();assert '未匹配' in preview('skyeye',behavior);shot('172-skyeye-behavior')
   assert not received and rp.exists() and (state/'admin.json').read_bytes()==before
   rules=json.loads(rp.read_text());assert rules['builtin_alert_policies'] and rules['legacy_alerts']['ips']
   with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
    for s in (ips,sky,behavior):udp.sendto(s.encode(),('127.0.0.1',up))
   for _ in range(100):
    if len(received)==2:break
    time.sleep(.05)
   assert len(received)==2 and any('[部分解析]' in x['title'] for x in received) and not any('安全行为' in x['title'] for x in received),received
   go('/');pg.get_by_text('运行统计明细',exact=True).click();assert pg.locator('.diag-group tr').filter(has=pg.get_by_text('部分解析',exact=True)).locator('strong').inner_text()=='1'
   shot('172-diagnostics')
   pg.set_viewport_size({'width':390,'height':844})
   for route in ['/alerts','/alerts?edit=edit&id=legacy:ips','/notifications','/rules']:
    go(route);assert pg.evaluate('document.documentElement.scrollWidth<=innerWidth+1'),route
   shot('172-mobile-rules');assert not errors,errors
   print('PASS nine rendered pages; migrated IPS threshold/filter/dedup; built-in edit/no delete, legacy panels removed; threshold suppresses then permits; partial preview default blocked then explicit opt-in; non-alarm excluded; preview no side effects; real UDP and 2 local mock HTTP notifications; partial statistic; mobile width; zero JS errors')
   br.close()
 finally:
  p.terminate();p.wait(timeout=30)
server.shutdown()
