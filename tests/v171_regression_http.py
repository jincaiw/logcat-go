#!/usr/bin/env python3
"""Real binary HTTP/UDP upgrade and regression tests using isolated data and local notification endpoint."""
import json, pathlib,re,socket,subprocess,sys,tempfile,time,datetime,threading
from http.server import BaseHTTPRequestHandler,HTTPServer
import httpx
from lxml import html
class Node:
 def __init__(self,el):self.el=el
 @property
 def text(self):return self.el.text_content()
 @property
 def name(self):return self.el.tag
 def get(self,k,d=None):return self.el.get(k,d)
 def __getitem__(self,k):return self.el.attrib[k]
 def __getattr__(self,k):
  return self.select_one(k)
 def select(self,selector):
  path='.'
  for part in selector.split():
   tag=re.match(r'^[a-zA-Z][\w-]*',part)
   path+='//'+(tag[0] if tag else '*')
   for k in re.findall(r'#([\w-]+)',part):path+=f'[@id="{k}"]'
   for k in re.findall(r'\.([\w-]+)',part):path+=f'[contains(concat(" ",normalize-space(@class)," ")," {k} ")]'
   for k,v in re.findall(r'\[([\w-]+)(?:="([^"]*)")?\]',part):path+=f'[@{k}="{v}"]' if v else f'[@{k}]'
  return [Node(x) for x in self.el.xpath(path)]
 def select_one(self,selector):
  results=self.select(selector)
  return results[0] if results else None
def BeautifulSoup(text,_):return Node(html.fromstring(text))
P=pathlib.Path(__file__).resolve().parents[1];B=P/'bin/logcat-linux-amd64';OLD=pathlib.Path(sys.argv[1]).resolve()
def free(kind):
 with socket.socket(socket.AF_INET,kind) as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def cmd(b,state,*args):return subprocess.check_output([str(b),'-state-dir',str(state),*args],text=True)
def wait(fn):
 for _ in range(160):
  if fn():return
  time.sleep(.04)
 raise AssertionError('timeout')
messages=[]
class FakeNotify(BaseHTTPRequestHandler):
 def do_POST(self):
  messages.append(json.loads(self.rfile.read(int(self.headers['Content-Length']))));self.send_response(200);self.end_headers();self.wfile.write(b'{"status":"ok"}')
 def log_message(self,*args):pass
notify=HTTPServer(('127.0.0.1',0),FakeNotify);threading.Thread(target=notify.serve_forever,daemon=True).start()
with tempfile.TemporaryDirectory() as tmp:
 root=pathlib.Path(tmp);state=root/'state';ext=root/'external';ext.mkdir()
 pw=re.search(r'初始/重置密码: (\S+)',cmd(OLD,state,'-init'))[1];assert len(pw)==8
 cred=(state/'admin.json').read_bytes();cfg=state/'config.json';rulepath=state/'rules.json';c=json.loads(cfg.read_text())
 wp=free(socket.SOCK_STREAM);up=free(socket.SOCK_DGRAM);c.update(web_addr=f'127.0.0.1:{wp}',udp_port=up,log_max_bytes=1024,max_connections=2,push_enabled=True,sendwbg_url=f'http://127.0.0.1:{notify.server_port}',notes_ids=['local-test'],legacy_source_ips=['127.0.0.1']);cfg.write_text(json.dumps(c))
 r=json.loads(rulepath.read_text());r['parsers'][0]['enabled']=True;r['alerts'][0]['enabled']=True
 r['devices']=[dict(id=f'waf{i}',name=f'WAF-{i}',ip=ip,type='WAF',vendor='Demo',model='A' if i<3 else 'B',parser_ids=['waf_example']) for i,ip in [(1,'127.0.0.1'),(2,'192.0.2.32'),(3,'192.0.2.33')]]
 rulepath.write_text(json.dumps(r));oldrules=rulepath.read_bytes();cmd(B,state,'-check-config');assert rulepath.read_bytes()==oldrules and (state/'admin.json').read_bytes()==cred
 base=f'http://127.0.0.1:{wp}'
 def run():
  p=subprocess.Popen([str(B),'-state-dir',str(state)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  def ready():
   if p.poll()!=None:raise AssertionError('startup failure')
   try:
    with socket.create_connection(('127.0.0.1',wp),timeout=.2):return True
   except OSError:return False
  wait(ready);return p
 def stop(p):p.terminate();assert p.wait(timeout=35)==0
 def session():return httpx.Client(trust_env=False,follow_redirects=True)
 s=session()
 def get(path):
  res=s.get(base+path,timeout=5);res.raise_for_status();return BeautifulSoup(res.text,'html.parser')
 def fields(form):
  f={}
  for x in form.select('input[name]')+form.select('select[name]')+form.select('textarea[name]'):
   if x.name=='textarea':f[x['name']]=x.text
   elif x.name=='select':
    o=x.select_one('option[selected]') or x.select_one('option');f[x['name']]=o.get('value',o.text)
   else:f[x['name']]=x.get('value','')
  return f
 def post(form,changes):
  f=fields(form);f.update(changes);res=s.post(base+form['action'],data=f,timeout=10);res.raise_for_status();return BeautifulSoup(res.text,'html.parser')
 def login():
  pg=post(get('/login').select_one('form'),{'username':'admin','password':pw});assert pg.h1.text=='运行总览'
 def editor(path,**kw):
  form=get(path).select_one('#entity-editor form');pg=post(form,dict(op='save_entity',**kw));assert '规则保存成功' in pg.select_one('.message').text,pg.select_one('.message').text
 p=run()
 try:
  login()
  for path,title in {'/':'运行总览','/input':'设备接入','/parsers':'解析管理','/rules':'样本测试','/alerts':'告警管理','/notifications':'通知管理','/logs':'日志查看','/config':'系统设置','/account':'账号安全'}.items():
   pg=get(path);assert pg.h1.text==title and pg.select_one('nav a[aria-current]')['href']==path
  print('PASS 1.7.0 -> 1.7.1 old credentials and rules unchanged before writes, all nine authenticated HTTP pages')
  pg=get('/parsers');assert '旧版内置解析器兼容设置' not in pg.text and pg.select_one('textarea[name=part]') is None
  f=get('/parsers?edit=edit&id=ips').select_one('#entity-editor form');assert fields(f)['source_ips']=='127.0.0.1'
  editor('/parsers?edit=edit&id=ips',keyword='vendor=ips')
  assert json.loads(rulepath.read_text())['builtin_adapters'][1]['keyword']=='vendor=ips'
  print('PASS built-in form edits migrated keyword/source settings')
  for model in ['A','B']:editor('/notifications?edit=new',id='model_'+model,title=model+' {{.device_name}}',content='型号 {{.device_model}} / {{.event_name}}')
  for model in ['A','B']:
   pg=get('/notifications');f=next(f for f in pg.select('form') if f.select_one('[name="model_key"]') and json.loads(fields(f)['model_key'])[-1]==model.lower())
   pg=post(f,{'template_id':'model_'+model});assert '保存成功' in pg.select_one('.message').text
  sample=(P/'examples/waf-json-demo.log').read_text()
  for i in (1,2,3):
   pg=get('/rules');f=pg.select_one('#sample-test form');pg=post(f,dict(op='preview',device=f'waf{i}',parser='waf_example',sample=sample));assert '测试完成' in pg.select_one('.message').text and ('A' if i<3 else 'B')+f' WAF-{i}' in pg.text and '解析字段' in pg.text
  assert not messages
  with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:udp.sendto(sample.encode(),('127.0.0.1',up))
  wait(lambda:messages);assert messages[0]['title']=='A WAF-1',messages
  print('PASS create templates, bind 2 models, 3 device previews, no preview side effects; real UDP -> selected model template -> local mock HTTP')
  pg=get('/notifications?delete=model_A');assert '暂不能删除' in pg.select_one('#delete-panel').text and '型号绑定' in pg.select_one('#delete-panel').text
  print('PASS referenced template deletion rejected')
  # Older/newer cursor over a 250 line historical file.
  date='2020-01-01';lp=state/'logs'/f'{date}.log';lp.write_text(''.join(f'line-{i:03d}\n' for i in range(250)))
  pg=get('/logs?kind=raw&date='+date);assert 'line-249' in pg.pre.text and 'line-149' not in pg.pre.text
  pg=get(next(a['href'] for a in pg.select('a[href]') if a.text=='更早一页'));assert 'line-149' in pg.pre.text and 'line-249' not in pg.pre.text
  pg=get(next(a['href'] for a in pg.select('a[href]') if a.text=='更新一页'));assert 'line-249' in pg.pre.text
  with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
   for i in range(40):udp.sendto((f'ROTATE-{i:02d}-'+'x'*160).encode(),('127.0.0.1',up));time.sleep(.005)
  date=datetime.date.today().isoformat()
  def rotated():
   files=list((state/'logs'/'raw').glob(date+'.log*'));joined=''.join(x.read_text() for x in files)
   return len(files)>1 and all(f'ROTATE-{i:02d}-' in joined for i in range(40))
  wait(rotated);pg=get('/logs?kind=raw');opts=pg.select('select[name="file"] option');assert len(opts)>1;pg=get('/logs?kind=raw&file='+opts[1].text);assert 'ROTATE-' in pg.pre.text
  print('PASS 250-line older/newer paging, 40/40 UDP records across actual rotation segments; archive selectable')
  form=get('/config').select_one('form[action="/config"]')
  pg=post(form,{'log_dir':'/etc'});assert '保存失败' in pg.select_one('.message').text
  form=get('/config').select_one('form[action="/config"]');pg=post(form,{'log_dir':str(ext)});assert '保存成功' in pg.select_one('.message').text
  assert json.loads(cfg.read_text())['log_dir']==str(ext);stop(p);p=run();s=session();login();assert str(ext) in get('/config').text
  with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:udp.sendto(b'NEW-PATH-MARKER',('127.0.0.1',up))
  wait(lambda:any(b'NEW-PATH-MARKER' in x.read_bytes() for x in (ext/'raw').glob('*.log*')))
  assert 'NEW-PATH-MARKER' in get('/logs?kind=raw').pre.text and lp.exists() and (state/'admin.json').read_bytes()==cred
  print('PASS invalid directory rejected, valid path persisted and used after restart; old logs and credentials retained')
  form=get('/account').select_one('form[action="/password"]');pg=post(form,dict(old=pw,username='admin',password='1234567',confirm='1234567'));assert '至少 8 个字符' in pg.text
  form=get('/account').select_one('form[action="/password"]');pg=post(form,dict(old=pw,username='admin',password='NewPass8',confirm='NewPass8'));assert pg.h1.text=='管理员登录';pw='NewPass8';login()
  print('PASS 7-char rejected, 8-char password change invalidates session and new login succeeds')
 finally:
  if p.poll() is None:stop(p)
notify.shutdown()
