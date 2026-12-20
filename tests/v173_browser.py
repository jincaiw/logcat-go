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
hdr='<30>Dec 14 15:01:00 test-waf safeline_event[1]: '
eid='0123456789abcdef0123456789abcdef'
obs=hdr+json.dumps(dict(scheme='http',src_ip='192.0.2.10',src_port=12345,dst_ip='192.0.2.20',dst_port=443,event_id=eid,host='example.test',method='POST',url_path='/login?token=DO_NOT_NOTIFY',req_header='Authorization: DO_NOT_NOTIFY',req_body='DO_NOT_NOTIFY',req_start_time=1797260460000),separators=(',',':'))
j=json.loads(obs[len(hdr):]);j.update(rsp_attack_type='info_leak',rsp_risk_level='high',req_action='allow',rsp_rule_id='rule-test',status_code=500)
attack=hdr+json.dumps(j,separators=(',',':'))
pos=hdr+'"sync_safeline_detect_log" "42" 1797260460 "'+eid+'" "http" "192.0.2.10" "192.0.2.20" 12345 443 "info_leak" null "info_leak" "high" null "high" "allow" null "allow" "rule-test" null "rule-test" "" "" null "" "" null "" "" null "" "POST" "example.test" "/login" "'
pos+='X'*(2048-len(pos))
partial=hdr+'{"scheme":"http","src_ip":"192.0.2.10","dst_ip":"192.0.2.20","req_body":"'
partial+='X'*(2048-len(partial))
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
    shot('173-page-'+(page.strip('/') or 'dashboard'))
   go('/parsers');assert '雷池 SafeLine WAF' in pg.locator('main').inner_text();shot('173-parsers')
   go('/parsers?edit=edit&id=logcat_safeline');assert pg.locator('.pipeline-step:has(option[value=tag]:checked) [data-param=arg]').input_value()=='safeline_event';field('source_ips').fill('127.0.0.1');save()
   go('/alerts');assert '雷池 WAF · 高危安全事件' in pg.locator('main').inner_text();shot('173-alerts')
   assert '信息泄露' in preview('logcat_safeline',attack) and '雷池 WAF [高危]' not in pg.locator('#sample-test').inner_text()
   go('/alerts?edit=edit&id=logcat_safeline_high');assert field('enabled').input_value()=='false' and field('allow_partial').input_value()=='false' and field('dedup_fields').input_value()=='event_id'
   field('enabled').select_option('true');shot('173-policy-edit');save()
   assert '雷池 WAF [高危]' in preview('logcat_safeline',attack);shot('173-sample-complete')
   assert '部分解析（报文截断）' in preview('logcat_safeline',pos) and '[部分解析]' not in pg.locator('#sample-test').inner_text()
   go('/alerts?edit=edit&id=logcat_safeline_high');pg.locator('#entity-editor details.notify-group summary').click();field('allow_partial').select_option('true');save()
   assert '[部分解析]' in preview('logcat_safeline',pos);shot('173-sample-partial')
   assert 'WAF 报文截断（风险未知）' in preview('logcat_safeline',partial) and '雷池 WAF [高危]' not in pg.locator('#sample-test').inner_text()
   assert 'WAF 访问观测' in preview('logcat_safeline',obs) and '雷池 WAF [高危]' not in pg.locator('#sample-test').inner_text()
   assert not received and (state/'admin.json').read_bytes()==before
   # Same event in JSON and positional format: one real HTTP delivery.
   with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
    for data in (attack,pos,obs,partial):udp.sendto(data.encode(),('127.0.0.1',up))
   for _ in range(100):
    if len(received)>=1:break
    time.sleep(.05)
   time.sleep(.6)
   assert len(received)==1 and '信息泄露' in received[0]['title'] and 'DO_NOT_NOTIFY' not in json.dumps(received[0]),received
   go('/');pg.get_by_text('运行统计明细',exact=True).click()
   assert pg.locator('.diag-group tr').filter(has=pg.get_by_text('部分解析',exact=True)).locator('strong').inner_text()=='2'
   shot('173-diagnostics')
   # Policy setting survives restarting from disk; password unchanged.
   p.terminate();p.wait(timeout=30)
   persisted=json.loads(rp.read_text());a=next(a for a in persisted['alerts'] if a['id']=='logcat_safeline_high');assert a['allow_partial'] and a['enabled']
   assert cmd(B,state,'-check-config')
   pg.set_viewport_size({'width':390,'height':844})
   assert pg.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
   assert not errors,errors
   print('PASS 9 page renders; v1.7.2 old hash/login preserved; adapter and policy edits; complete/partial/unknown/observation previews; no sample push; actual 4 UDP -> one local HTTP, duplicate event suppressed; no sensitive payload in notification; partial count=2; persisted config, mobile and zero JS errors')
   br.close()
 finally:
  p.terminate();p.wait(timeout=30)
server.shutdown()
