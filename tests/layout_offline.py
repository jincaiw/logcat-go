#!/usr/bin/env python3
"""Offline browser layout of actual server-rendered HTML, no browser navigation/network.
This is not end-to-end browser interaction testing."""
import http.cookiejar, pathlib, re, socket, subprocess, tempfile, time, urllib.parse, urllib.request
from playwright.sync_api import sync_playwright
P=pathlib.Path(__file__).resolve().parents[1]; binary=P/'bin/logcat-linux-amd64'
import json
with tempfile.TemporaryDirectory() as d:
 state=pathlib.Path(d);pw=re.search(r'初始/重置密码: (\S+)',subprocess.check_output([str(binary),'-state-dir',d,'-init'],text=True))[1]
 c=json.loads((state/'config.json').read_text())
 def free(kind):
  with socket.socket(socket.AF_INET,kind) as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
 port=free(socket.SOCK_STREAM);c['web_addr']=f'127.0.0.1:{port}';c['udp_port']=free(socket.SOCK_DGRAM);(state/'config.json').write_text(json.dumps(c))
 rules=json.loads((state/'rules.json').read_text());rules['devices']=[{'id':'waf_a','name':'示例网站防护A','ip':'192.0.2.31','type':'WAF','vendor':'示例厂商','model':'JSON示例','group':'核心安全','parser_ids':['waf_example']},{'id':'waf_b','name':'示例网站防护B','ip':'192.0.2.32','type':'WAF','vendor':'示例厂商','model':'JSON示例','group':'核心安全','parser_ids':['waf_example']}];(state/'rules.json').write_text(json.dumps(rules))
 proc=subprocess.Popen([str(binary),'-state-dir',d],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 try:
  for _ in range(100):
   try:
    with socket.create_connection(('127.0.0.1',port),timeout=.2):break
   except OSError:time.sleep(.05)
  else:raise RuntimeError('startup timeout')
  base=f'http://127.0.0.1:{port}';op=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
  def get(path):return op.open(base+path,timeout=5).read().decode()
  login=get('/login'); csrf=re.search(r'name="csrf" value="([^"]+)"',login)[1];op.open(base+'/login',urllib.parse.urlencode(dict(username='admin',password=pw,csrf=csrf)).encode()).close()
  docs={'/login':login,**{x:get(x) for x in ['/','/input','/parsers','/alerts','/notifications','/rules','/logs','/config','/account','/input?edit=new','/parsers?edit=edit&id=waf_example','/alerts?edit=new','/logs?kind=unidentified']}}
  with sync_playwright() as p:
   browser=p.chromium.launch(executable_path='/usr/bin/chromium',headless=True,args=['--no-sandbox','--disable-dev-shm-usage'])
   page=browser.new_page()
   for width in (1366,768,390,320):
    page.set_viewport_size({'width':width,'height':900})
    for route,html in docs.items():
     page.set_content(html,wait_until='domcontentloaded');assert page.locator('h1').count()==1,(route,width)
     assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'),(route,width,page.evaluate('document.documentElement.scrollWidth'))
     if width==1366 and route in ('/input','/parsers?edit=edit&id=waf_example','/alerts?edit=new'):page.screenshot(path=str(P/({'/input':'device-preview.png','/parsers?edit=edit&id=waf_example':'parser-preview.png','/alerts?edit=new':'alert-preview.png'}[route])),full_page=True)
     if width==390 and route=='/account':page.screenshot(path=str(P/'account-mobile-preview.png'),full_page=True)
    print('PASS offline layout 14 routes, width',width)
   browser.close()
 finally:proc.terminate();proc.wait(timeout=40)
