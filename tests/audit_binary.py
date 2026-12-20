import tempfile, pathlib, json, re, subprocess, socket, time, urllib.request, urllib.parse, http.cookiejar, http.server, threading, ssl, os
P=pathlib.Path(__file__).resolve().parents[1]; B=str(P/'bin/logcat-linux-amd64')
class Mock(http.server.BaseHTTPRequestHandler):
    calls=[]
    def do_POST(self):
        self.calls.append(json.loads(self.rfile.read(int(self.headers['Content-Length'])))); self.send_response(200); self.end_headers(); self.wfile.write(b'{"status":"ok"}')
    def log_message(self,*a):pass
server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Mock);threading.Thread(target=server.serve_forever,daemon=True).start()
def free(kind):
    with socket.socket(socket.AF_INET,kind) as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def until(f,timeout=8):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        if f():return
        time.sleep(.05)
    raise AssertionError('timeout')
with tempfile.TemporaryDirectory() as t:
    d=pathlib.Path(t);args=[B,'-state-dir',t];p=None
    def start():
        global p
        p=subprocess.Popen(args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        def ready():
            if p.poll() is not None:raise AssertionError('exited')
            try:
                with socket.create_connection(('127.0.0.1',wp),timeout=.2):return True
            except OSError:return False
        until(ready)
    def stop():
        p.terminate(); assert p.wait(timeout=35)==0
    def login(pw,scheme='http'):
        base=f'{scheme}://127.0.0.1:{wp}';op=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
        resp=op.open(base+'/login');html=resp.read().decode();csrf=re.search(r'name="csrf" value="([^"]+)"',html)[1]
        resp=op.open(base+'/login',urllib.parse.urlencode(dict(username='admin',password=pw,csrf=csrf)).encode());assert resp.url==base+'/'
        return op,base
    try:
        pw=re.search(r'初始/重置密码: (\S+)',subprocess.check_output(args+['-init'],text=True))[1];assert len(pw)==8
        c=json.loads((d/'config.json').read_text());assert c['web_addr']=='0.0.0.0:8080' and c['udp_port']==9999
        wp=free(socket.SOCK_STREAM);up=free(socket.SOCK_DGRAM);c.update(web_addr=f'0.0.0.0:{wp}',udp_port=up,push_enabled=True,sendwbg_url=f'http://127.0.0.1:{server.server_port}/push',notes_ids=['test1'],max_connections=8,exclude_keywords=[])
        (d/'config.json').write_text(json.dumps(c))
        r=json.loads((d/'rules.json').read_text());r['parsers'][0]['enabled']=True;r['parsers'][0]['source_ips']=[];r['alerts'][0]['enabled']=True;r['devices']=[dict(id='waf',name='WAF test',ip='127.0.0.1',type='WAF',parser_ids=['waf_example'])];(d/'rules.json').write_text(json.dumps(r));subprocess.run(args+['-check-config'],check=True)
        start();op,base=login(pw); print('PASS fresh init / defaults / real binary login')
        # Exercise the new notification endpoint through authenticated HTTP.
        page=op.open(base+'/notifications').read().decode();csrf=re.search(r'name="csrf" value="([^"]+)"',page)[1]
        assert '通知连通性测试' in page
        def test_send(id,confirm):
            return op.open(base+'/notifications',urllib.parse.urlencode(dict(csrf=csrf,op='test_notification',recipient=id,confirm_send=confirm)).encode()).read().decode()
        assert '测试发送失败' in test_send('test1','') and not Mock.calls
        assert '测试发送失败' in test_send('unknown','yes') and not Mock.calls
        assert '测试发送成功' in test_send('test1','yes') and len(Mock.calls)==1 and '非真实告警' in Mock.calls[0]['title']
        assert '测试发送失败' in test_send('test1','yes') and len(Mock.calls)==1
        Mock.calls.clear(); print('PASS authenticated notification test: confirmation, recipient restriction, one send, rate limit')

        sample=json.loads((P/'examples/waf-json-demo.log').read_text());sample.update(device_type='WAF',log_type='attack',attack_name='Audit Test',risk_level='high',client_ip='192.0.2.9',server_ip='192.0.2.8',domain='test.example',request_uri='/login?token=secret',action='allow',rule_id='100')
        def udp(v):
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.sendto(json.dumps(v).encode(),('127.0.0.1',up))
        udp(sample);until(lambda:len(Mock.calls)==1); assert Mock.calls[0]['notesid']=='test1' and 'secret' not in Mock.calls[0]['content'];udp(sample);udp(dict(sample,log_type='access'));udp(dict(sample,domain='other.example'));until(lambda:len(Mock.calls)>=2);time.sleep(.4);assert len(Mock.calls)==2;print('PASS real UDP → WAF parser → scope/alert → mock HTTP, dedup and access suppression')
        # Test controlled ingest of unknown logs, counting raw file entries rather than asserting arbitrary production EPS.
        n=500;beg=time.monotonic()
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            for i in range(n):s.sendto(f'AUDIT_BURST_{i:04d}'.encode(),('127.0.0.1',up));time.sleep(.001)
        def count():return sum(x.read_bytes().count(b'AUDIT_BURST_') for x in (d/'logs'/'raw').glob('20*.log'))
        until(lambda:count()==n);print(f'PASS controlled local UDP input {n}/{n} written, elapsed {time.monotonic()-beg:.2f}s (not throughput benchmark)')
        before=(d/'rules.json').read_bytes();stop();assert (d/'rules.json').read_bytes()==before;new=re.search(r'初始/重置密码: (\S+)',subprocess.check_output(args+['-reset-password'],text=True))[1];assert len(new)==8;start();login(new);assert count()==n;print('PASS graceful stop, password reset, restart and history/rules retained');stop()
        # Actual HTTPS, test certificate only.
        cert=d/'cert.pem';key=d/'key.pem';subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=localhost'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);c.update(tls_cert=str(cert),tls_key=str(key));(d/'config.json').write_text(json.dumps(c));subprocess.run(args+['-check-config'],check=True);start();op,base=login(new,'https');print('PASS HTTPS actual TLS and login (self-signed cert, test only)');stop()
    finally:
        if p and p.poll() is None:p.kill();p.wait()
server.shutdown()
