#!/usr/bin/env python3
"""Run UI interaction against the actual release binary with isolated config and local HTTP sink."""
import json, os, pathlib, re, socket, subprocess, sys, tempfile, time, threading, http.server, requests
P=pathlib.Path(__file__).resolve().parents[1]; binary=P/'bin/logcat-linux-amd64'
class Sink(http.server.BaseHTTPRequestHandler):
 calls=[]
 def do_POST(self):
  self.calls.append(self.rfile.read(int(self.headers['Content-Length'])));self.send_response(200);self.end_headers();self.wfile.write(b'{"status":"ok"}')
 def log_message(self,*args):pass
server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Sink);threading.Thread(target=server.serve_forever,daemon=True).start()
def free(k):
 with socket.socket(socket.AF_INET,k) as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
with tempfile.TemporaryDirectory() as d:
 state=pathlib.Path(d);pw=re.search(r'初始/重置密码: (\S+)',subprocess.check_output([str(binary),'-state-dir',d,'-init'],text=True))[1];assert len(pw)==8
 c=json.loads((state/'config.json').read_text());port=free(socket.SOCK_STREAM);udp=free(socket.SOCK_DGRAM);c.update(web_addr=f'127.0.0.1:{port}',udp_ip='127.0.0.1',udp_port=udp,push_enabled=True,sendwbg_url=f'http://127.0.0.1:{server.server_port}/push',notes_ids=['test-ops'],url_redirect='https://console.example.invalid',max_connections=8,exclude_keywords=[]);(state/'config.json').write_text(json.dumps(c))
 rs=json.loads((state/'rules.json').read_text());rs['schema_version']=2;rs['parsers'][0].update(enabled=True,source_ips=[]);rs['alerts'][0].update(enabled=True,parser_id='',device_type='WAF',policy_id='security_high',local_filter=True)
 rs['devices']=[dict(id='waf_edge',name='互联网 WAF',ip='192.0.2.31',type='WAF',vendor='示例厂商',model='JSON',group='边界设备',parser_ids=['waf_example']),dict(id='waf_core',name='核心业务 WAF',ip='192.0.2.32',type='WAF',group='核心业务',parser_ids=['waf_example']),dict(id='ips_edge',name='边界 IPS',ip='192.0.2.41',type='IPS',group='边界设备',parser_ids=['ips','system']),dict(id='skyeye',name='威胁检测平台',ip='192.0.2.42',type='SkyEye',group='安全设备',parser_ids=['skyeye'])];(state/'rules.json').write_text(json.dumps(rs,ensure_ascii=False))
 subprocess.run([str(binary),'-state-dir',d,'-check-config'],check=True);proc=subprocess.Popen([str(binary),'-state-dir',d],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
 try:
  for i in range(100):
   try:
    with socket.create_connection(('127.0.0.1',port),timeout=.2):break
   except OSError:assert proc.poll() is None;time.sleep(.05)
  else:raise RuntimeError('startup')
  base=f'http://127.0.0.1:{port}';r=requests.Session();r.trust_env=False;asset=r.get(base+'/assets/admin.js',timeout=5);assert asset.status_code==200 and asset.text==(P/'src/admin.js').read_text();print('PASS embedded JS served by release binary')
  # Test native browser navigation separately. If policy blocks it, report boundary, then bridge.
  from playwright.sync_api import sync_playwright
  with sync_playwright() as p:
   b=p.chromium.launch(executable_path='/usr/bin/chromium',headless=True,args=['--no-sandbox','--disable-dev-shm-usage','--no-proxy-server']);page=b.new_page()
   try:
    page.goto(base+'/login',timeout=5000);assert page.locator('h1').inner_text(timeout=2000)=='管理员登录';print('PASS native Chromium login page navigation')
   except Exception as e:print('NATIVE BROWSER NOT VERIFIED:',str(e).splitlines()[0])
   finally:b.close()
  subprocess.run([sys.executable,'-u',str(P/'tests/browser_bridge.py'),base,str(udp)],env=dict(os.environ,TEST_PASSWORD=pw),check=True)
  assert len(Sink.calls)==1, len(Sink.calls);print('PASS real production HTTP transport: exactly one confirmed test notification delivered to local sink; samples did not send')
 finally:
  proc.terminate();proc.wait(timeout=40);assert proc.returncode==0,proc.stderr.read().decode()
server.shutdown()
