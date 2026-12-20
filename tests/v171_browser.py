#!/usr/bin/env python3
"""Production binary and actual Chromium: all parser editors, sample previews, UDP, counters, mock HTTP."""
import json, os, pathlib, re, socket, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler,HTTPServer
from playwright.sync_api import sync_playwright
P=pathlib.Path(__file__).resolve().parents[1]; B=P/'bin/logcat-linux-amd64'; OLD=pathlib.Path(sys.argv[1]).resolve()
shots=P/'acceptance/screenshots';shots.mkdir(exist_ok=True,parents=True)
def free(kind):
 with socket.socket(socket.AF_INET,kind) as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def cmd(b,state,*args):return subprocess.check_output([str(b),'-state-dir',str(state),*args],text=True)
received=[]
class Mock(BaseHTTPRequestHandler):
 def do_POST(self):
  data=json.loads(self.rfile.read(int(self.headers['Content-Length'])));received.append(data)
  fail='LEEF port down' in data['title'] or ('CEF port down' in data['title'] and data['notesid']=='two')
  self.send_response(500 if fail else 200);self.end_headers();self.wfile.write(b'{"status":"error"}' if fail else b'{"status":"ok"}')
 def log_message(self,*args):pass
server=HTTPServer(('127.0.0.1',0),Mock);threading.Thread(target=server.serve_forever,daemon=True).start()
fixtures=[
 # rule ID, type, source match, field mapping, sample, expected event, expected envelope
 ('j171','json','kind | eq | json','event_name = event','<134>1 2026-12-16T12:00:00+08:00 host japp - - - {"kind":"json","event":"JSON port down"}','JSON port down','RFC 5424 v1'),
 ('k171','kv','old | eq | yes','event_name = event','<134>Dec 16 12:00:00 host app: old=yes;event=KV port down','KV port down','RFC 3164'),
 ('q171','kv_quoted','quoted | eq | yes','event_name = event','<134>Dec 16 12:00:00 host app: quoted=yes;event="quoted port; down"','quoted port; down','RFC 3164'),
 ('r171','regex','ev | exists |','event_name = ev','<134>Dec 16 12:00:00 host app: RX Regex port down','Regex port down','RFC 3164'),
 ('c171','cef','cef.event_id | eq | LINK','event_name = cef.name','<134>Dec 16 12:00:00 host CEF:0|Vendor|Switch|1|LINK|CEF port down|7|src=192.0.2.9','CEF port down','RFC 3164'),
 ('l171','leef','leef.event_id | eq | LINK','event_name = msg','<134>1 - host leef - - - LEEF:2.0|Vendor|Switch|1|LINK|x5E|src=192.0.2.9^msg=LEEF port down','LEEF port down','RFC 5424 v1'),
 ('s171','syslog','@syslog.sd.meta/event | exists |','event_name = @syslog.sd.meta/event','<134>1 - host sdapp - - [meta event="SD port down"]','SD port down','RFC 5424 v1'),
]
with tempfile.TemporaryDirectory() as d:
 state=pathlib.Path(d)/'state';pw=re.search(r'初始/重置密码: (\S+)',cmd(OLD,state,'-init'))[1]
 cfg=state/'config.json';rpath=state/'rules.json';cred=(state/'admin.json').read_bytes();rules=rpath.read_bytes()
 c=json.loads(cfg.read_text());wp=free(socket.SOCK_STREAM);up=free(socket.SOCK_DGRAM)
 c.update(web_addr=f'127.0.0.1:{wp}',udp_port=up,max_connections=2,push_enabled=True,sendwbg_url=f'http://127.0.0.1:{server.server_port}',notes_ids=['one','two'],retry_count=1,legacy_source_ips=['127.0.0.1'])
 cfg.write_text(json.dumps(c));cfgbytes=cfg.read_bytes();cmd(B,state,'-check-config');assert rpath.read_bytes()==rules and (state/'admin.json').read_bytes()==cred and cfg.read_bytes()==cfgbytes
 base=f'http://127.0.0.1:{wp}'
 def start():
  p=subprocess.Popen([str(B),'-state-dir',str(state)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  for _ in range(120):
   if p.poll() is not None:raise AssertionError('start exit')
   try:
    with socket.create_connection(('127.0.0.1',wp),timeout=.2):return p
   except OSError:time.sleep(.05)
  raise AssertionError('start timeout')
 def stop(p):p.terminate();assert p.wait(timeout=40)==0
 proc=start()
 try:
  with sync_playwright() as pl:
   br=pl.chromium.launch(executable_path=os.environ['CHROMIUM_PATH'],headless=True,args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
   pg=br.new_page(viewport={'width':1440,'height':1000});errors=[];pg.on('pageerror',lambda e:errors.append(str(e)))
   def go(path):pg.goto(base+path,wait_until='domcontentloaded')
   def login():
    go('/login');pg.locator('[name=username]').fill('admin');pg.locator('[name=password]').fill(pw);pg.get_by_role('button',name='登录',exact=True).click();assert pg.locator('h1').inner_text()=='运行总览'
   def shot(name):pg.screenshot(path=str(shots/(name+'.png')),full_page=True)
   def save():
    pg.locator('#entity-editor').get_by_role('button',name='保存').click();assert '规则保存成功' in pg.locator('.message').inner_text(),pg.locator('.message').inner_text()
   def summary():
    return {card.locator('small').first.inner_text():int(card.locator('b').inner_text().split()[0]) for card in pg.locator('.dashboard-core .stat').all()}
   def rownum(label):
    row=pg.locator('.diag-group tr').filter(has=pg.get_by_text(label,exact=True));assert row.count()==1,label
    return int(row.locator('td').nth(1).locator('strong').inner_text().split()[0])
   login();assert '尚未收到 Syslog 日志' in pg.locator('.diag-summary').inner_text()
   assert len(summary())==4 and all(v==0 for v in summary().values())
   assert not pg.locator('#stats-detail').get_attribute('open');shot('171-dashboard-empty')
   pg.get_by_text('运行统计明细',exact=True).click();assert pg.locator('#stats-detail').get_attribute('open') is not None
   assert 'WAF 解析成功' not in pg.locator('#stats-detail').inner_text();assert '当前等待处理' in pg.locator('#stats-detail').inner_text();shot('171-dashboard-details-empty')
   for rid,kind,match,mapping,sample,event,fmt in fixtures:
    go('/parsers?edit=new');pg.locator('#entity-editor [name=id]').fill(rid);pg.locator('#entity-editor [name=device_type]').fill('switch');pg.locator('#entity-editor [name=enabled]').select_option('true');pg.locator('#entity-editor .pipeline-head select').select_option(kind);pg.locator('#entity-editor [name=source_ips]').fill('127.0.0.1')
    assert pg.locator('#entity-editor .pipeline-args label:has-text("字段分隔符") input').is_visible()==(kind in ('kv','kv_quoted'));assert pg.locator('#entity-editor .pipeline-args label:has-text("命名捕获表达式") input').is_visible()==(kind=='regex')
    if kind in ('kv','kv_quoted'):pg.locator('#entity-editor .pipeline-args label:has-text("字段分隔符") input').fill(';');pg.locator('#entity-editor .pipeline-args [data-param=extra]').fill('=')
    if kind=='regex':pg.locator('#entity-editor .pipeline-args label:has-text("命名捕获表达式") input').fill(r'^RX (?P<ev>.+)$')
    pg.locator('#entity-editor [name=match]').fill(match);pg.locator('#entity-editor [name=mapping]').fill(mapping+'\nhost = @syslog.hostname');pg.locator('#entity-editor [name=required_fields]').fill('event_name')
    if kind=='cef':shot('171-parser-cef-editor')
    save()
   go('/parsers');pg.get_by_text('支持的日志格式及字段映射',exact=True).click();shot('171-parsers-formats')
   go('/alerts?edit=new');pg.locator('#entity-editor [name=id]').fill('a171');pg.locator('#entity-editor [name=enabled]').select_option('true');pg.locator('#entity-editor [name=conditions]').fill('event_name | exists |');pg.locator('#entity-editor details.notify-group summary').click();pg.locator('#entity-editor [name=dedup_seconds]').fill('0');save()
   for rid,kind,match,mapping,sample,event,fmt in fixtures:
    go('/rules');pg.locator('[name=source]').fill('127.0.0.1');pg.locator('[name=parser]').select_option(rid);pg.locator('[name=sample]').fill(sample)
    pg.get_by_role('button',name='仅测试，不推送').click();assert '解析成功' in pg.locator('#sample-test').inner_text() and event in pg.locator('#sample-test').inner_text() and ('报文封装：'+fmt) in pg.locator('#sample-test').inner_text()
    assert pg.get_by_text('日志告警：'+event,exact=True).count()==1,(kind,pg.locator('#sample-test').inner_text())
    if kind in ['cef','leef','syslog']:shot('171-sample-'+kind)
   go('/');assert all(v==0 for v in summary().values()) and not received
   print('PASS 7 format editors saved via real browser; conditional controls, all 7 sample previews end-to-end, no statistics or HTTP side effect')
   with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
    for case in fixtures:udp.sendto(case[4].encode(),('127.0.0.1',up));time.sleep(.02)
    udp.sendto(b'<192>invalid PRI',('127.0.0.1',up));udp.sendto(b'{"kind":"unknown","event":"ignored"}',('127.0.0.1',up))
   for _ in range(100):
    go('/')
    if len(received)==14 and summary().get('全部接收人成功')==5:break
    time.sleep(.05)
   else:raise AssertionError((received,summary()))
   assert summary()=={'Syslog 接收':9,'解析成功':7,'告警命中':7,'全部接收人成功':5},summary()
   assert '本次启动以来出现异常记录' in pg.locator('.diag-summary').inner_text();shot('171-dashboard-real-udp')
   pg.get_by_text('运行统计明细',exact=True).click()
   for label,num in [('未匹配',1),('解析失败',1),('进入通知处理',7),('部分接收人成功',1),('全部接收人失败',1),('接收人成功',11),('接收人失败',3),('接收队列丢弃',0),('通知队列丢弃',0)]:
    assert rownum(label)==num,(label,rownum(label),num)
   shot('171-dashboard-real-details');print('PASS real 9 UDP datagrams, 7 parsed/hits, 1 malformed and 1 unmatched, 14 real local HTTP calls, 5 full success/1 partial/1 total failed, 11 recipient success/3 recipient failure')
   pg.get_by_text('解析失败',exact=True).last.click();assert '设备识别诊断' in pg.locator('main').inner_text()
   pg.set_viewport_size({'width':390,'height':844})
   for path in ['/','/parsers','/rules']:
    go(path)
    if path=='/':pg.get_by_text('运行统计明细',exact=True).click()
    if path=='/parsers':pg.get_by_text('支持的日志格式及字段映射',exact=True).click()
    assert pg.evaluate('document.documentElement.scrollWidth <= innerWidth + 1'),path;shot('171-mobile-'+(path.strip('/') or 'dashboard'))
   assert not errors,errors
   print('PASS responsive 390px dashboard, format guide and sample page; diagnostic link and no browser JS errors')
   br.close()
 finally:
  if proc.poll() is None:stop(proc)
server.shutdown()
