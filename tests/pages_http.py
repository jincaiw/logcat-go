#!/usr/bin/env python3
"""Actual running binary, HTTP cookie session and HTML forms; not visual browser testing."""
import json,pathlib,re,socket,subprocess,sys,tempfile,time,urllib.request,urllib.parse,http.cookiejar
from html.parser import HTMLParser
P=pathlib.Path(__file__).resolve().parents[1]; NEW=P/'bin/logcat-linux-amd64'; OLD=pathlib.Path(sys.argv[1])
class Page(HTMLParser):
 def __init__(self,text):
  super().__init__();self.text=text;self.forms=[];self.form=None;self.field=None;self.buf='';self.options=[];self.links=[];self.feed(text)
 def handle_starttag(self,tag,attrs):
  a=dict(attrs)
  if tag=='a':self.links.append(a)
  if tag=='form':self.form={'action':a.get('action',''),'fields':{}};self.forms.append(self.form)
  if self.form is None:return
  if tag=='input' and a.get('name'):self.form['fields'][a['name']]=a.get('value','')
  if tag in ('textarea','select') and a.get('name'):self.field=a['name'];self.buf='';self.options=[]
  if tag=='option' and self.field:self.options.append([a.get('value'), 'selected' in a,''])
 def handle_data(self,data):
  if self.field:
   self.buf+=data
   if self.options:self.options[-1][2]+=data
 def handle_endtag(self,tag):
  if self.form is not None and self.field and tag in ('textarea','select'):
   if tag=='select':
    v=next((x for x in self.options if x[1]),self.options[0]);self.form['fields'][self.field]=v[0] if v[0] is not None else v[2].strip()
   else:self.form['fields'][self.field]=self.buf
   self.field=None;self.options=[]
  if tag=='form':self.form=None
 def form_for(self,op):return next(f for f in self.forms if f['fields'].get('op')==op)
def free_port(kind):
 with socket.socket(socket.AF_INET,kind) as s:s.bind(('0.0.0.0',0));return s.getsockname()[1]
with tempfile.TemporaryDirectory() as tmp:
 state=pathlib.Path(tmp);pw=re.search(r'初始/重置密码: (\S+)',subprocess.check_output([str(OLD),'-state-dir',tmp,'-init'],text=True))[1]
 cfg=state/'config.json';c=json.loads(cfg.read_text());port=free_port(socket.SOCK_STREAM);c['web_addr']=f'0.0.0.0:{port}';c['udp_port']=free_port(socket.SOCK_DGRAM);cfg.write_text(json.dumps(c));before={n:(state/n).read_bytes() for n in ('config.json','admin.json','rules.json')}
 subprocess.check_call([str(NEW),'-state-dir',tmp,'-init']);subprocess.check_call([str(NEW),'-state-dir',tmp,'-check-config']);assert all((state/n).read_bytes()==v for n,v in before.items())
 proc=subprocess.Popen([str(NEW),'-state-dir',tmp],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
 try:
  for _ in range(100):
   try:
    with socket.create_connection(('127.0.0.1',port),timeout=.2):break
   except OSError:assert proc.poll() is None;time.sleep(.05)
  else:raise AssertionError('startup')
  base=f'http://127.0.0.1:{port}';opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
  def get(path):
   with opener.open(base+path,timeout=5) as r:return Page(r.read().decode()),r.geturl()
  def post(form,changes):
   f=dict(form['fields'],**changes)
   with opener.open(base+form['action'],urllib.parse.urlencode(f,doseq=True).encode(),timeout=5) as r:return Page(r.read().decode()),r.geturl()
  pg,u=get('/parsers');assert u.endswith('/login');pg,u=post(pg.forms[0],{'username':'admin','password':pw});assert '<h1>运行总览</h1>' in pg.text
  routes={'运行总览':'/','设备接入':'/input','解析管理':'/parsers','告警管理':'/alerts','通知管理':'/notifications','样本测试':'/rules','日志查看':'/logs','系统设置':'/config','账号安全':'/account'}
  for title,path in routes.items():
   pg,u=get(path);assert u==base+path and '<h1>'+title+'</h1>' in pg.text;assert [x['href'] for x in pg.links if x.get('aria-current')=='page']==[path];assert '</html>' in pg.text and 'ZgotmplZ' not in pg.text
  print('PASS prior-version credential retained, all 9 independent HTTP routes and menu links')
  pg,_=get('/input');pg,_=post(pg.form_for('config'),{'udp_port':'1514'});assert '配置保存成功' in pg.text and '尚未生效' in pg.text;updated=json.loads(cfg.read_text());assert updated==dict(c,udp_port=1514)
  pg,_=post(pg.form_for('config'),{'udp_port':'0'});assert '保存失败' in pg.text and json.loads(cfg.read_text())==updated
  for path in ('/parsers','/alerts','/notifications','/config'):
   pg,_=get(path);pg,_=post(pg.form_for('config'),{});assert '配置保存成功' in pg.text and json.loads(cfg.read_text())==updated
  print('PASS actual HTML form submissions for 5 config groups, invalid port rejected, only expected field changed')
  pg,_=get('/parsers');f=pg.form_for('rules');part=json.loads(f['fields']['part']);part[0]['enabled']=True;pg,_=post(f,{'part':json.dumps(part)});assert '规则保存成功' in pg.text
  pg,_=get('/alerts');f=pg.form_for('rules');part=json.loads(f['fields']['part']);part['alerts'][0]['enabled']=True;pg,_=post(f,{'part':json.dumps(part)});assert '规则保存成功' in pg.text
  pg,_=get('/notifications');f=pg.form_for('rules');part=json.loads(f['fields']['part']);part[0]['title']='WAF测试 {{.event_name}}';pg,_=post(f,{'part':json.dumps(part)});assert '规则保存成功' in pg.text;rs=json.loads((state/'rules.json').read_text());assert rs['parsers'][0]['enabled'] and rs['alerts'][0]['enabled'] and rs['templates'][0]['title'].startswith('WAF测试')
  pg,_=get('/rules');f=next(x for x in pg.forms if x['action']=='/rules');pg,_=post(f,{'op':'preview','source':'192.0.2.20','sample':(P/'examples/waf-json-demo.log').read_text().strip()});assert '测试完成' in pg.text and 'WAF测试' in pg.text and not updated['push_enabled'];assert json.loads((state/'rules.json').read_text())==rs;assert '推送未启用' in pg.text and '不模拟实时去重' in pg.text
  # A04 / L02: partial legacy map must remain operable, and filtered preview must not mutate runtime rules.
  pg,_=get('/alerts');f=pg.form_for('rules');part=json.loads(f['fields']['part']);del part['legacy_alerts']['ips'];pg,_=post(f,{'part':json.dumps(part)});assert '规则保存成功' in pg.text
  assert json.loads((state/'rules.json').read_text())['legacy_alerts']['ips'] is True
  toggle=next(x for x in pg.forms if x['fields'].get('id')=='legacy:ips');pg,_=post(toggle,{'enabled':'false'});assert '规则保存成功' in pg.text and json.loads((state/'rules.json').read_text())['legacy_alerts']['ips'] is False
  rs=json.loads((state/'rules.json').read_text());pg,_=get('/rules');f=next(x for x in pg.forms if x['action']=='/rules');draft=json.loads(f['fields']['rules']);draft['alerts'][0]['local_filter']=True;draft['alerts'][0]['exclude_keywords']=['SQL注入'];pg,_=post(f,{'op':'preview','source':'192.0.2.20','sample':(P/'examples/waf-json-demo.log').read_text().strip(),'rules':json.dumps(draft,ensure_ascii=False)});assert '关键词过滤' in pg.text and 'SQL注入' in pg.text and json.loads((state/'rules.json').read_text())==rs
  print('PASS actual legacy default toggle and filtered dry-run without rule changes')
  # Rule toggle uses a revision-checked POST and redirects to a fresh page.
  pg,_=get('/parsers');f=pg.form_for('toggle');pg,_=post(f,{'enabled':'false'});assert '规则保存成功' in pg.text and not json.loads((state/'rules.json').read_text())['parsers'][0]['enabled'];pg,_=post(f,{'enabled':'true'});assert '规则保存失败' in pg.text;pg,_=get('/parsers');pg,_=post(pg.form_for('toggle'),{'enabled':'true'});assert '规则保存成功' in pg.text and json.loads((state/'rules.json').read_text())['parsers'][0]['enabled']
  (state/'logs'/'2020-01-01.log').write_text('historical marker');pg,_=get('/logs?kind=raw&date=2020-01-01');assert 'historical marker' in pg.text;assert any(x['href']=='/logs?kind=raw&date=2020-01-01' for x in pg.links)
  print('PASS rule toggles, stale revision rejection, historical log date selection')
  print('PASS parser/alert/template section updates and WAF sample preview without saving or sending')
  with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.sendto(b'http acceptance marker',('127.0.0.1',c['udp_port']))
  for _ in range(50):
   pg,_=get('/logs?kind=raw')
   if 'http acceptance marker' in pg.text:break
   time.sleep(.05)
  else:raise AssertionError('missing log')
  assert 'http acceptance marker' not in get('/')[0].text;assert any(x['href']=='/logs?kind=raw' for x in pg.links)
  # Actual HTML CRUD with shared parser and scope-based alerts.
  def editor(path):
   pg,_=get(path);return next(f for f in pg.forms if 'edit_revision' in f['fields'] and 'id' in f['fields'] and ('name' in f['fields'] or 'conditions' in f['fields'] or 'mapping' in f['fields']))
  for ident,ip in [('waf_a','192.0.2.31'),('waf_b','192.0.2.32')]:
   f=editor('/input?edit=new');pg,_=post(f,{'op':'save_entity','id':ident,'name':ident,'ip':ip,'type':'WAF','vendor':'demo','model':'sample','group':'core','parser_ids':['waf_example']});assert '规则保存成功' in pg.text,pg.text
  assert 'waf_a' in get('/input?q=waf_a')[0].text and 'waf_b' not in get('/input?q=waf_a')[0].text
  f=editor('/input?edit=edit&id=waf_a');pg,_=post(f,{'op':'save_entity','name':'测试WAF-A','parser_ids':['waf_example']});assert '规则保存成功' in pg.text and '测试WAF-A' in pg.text
  # Existing parser can be copied without changing the original, then deleted if unreferenced.
  f=editor('/parsers?edit=copy&id=waf_example');pg,_=post(f,{'op':'save_entity','id':'waf_copy','enabled':'false'});assert '规则保存成功' in pg.text and 'waf_copy' in pg.text
  f=editor('/parsers?edit=edit&id=waf_copy');pg,_=post(f,{'op':'delete_entity'});assert '规则保存成功' in pg.text and 'waf_copy' not in pg.text
  pg,_=get('/alerts');part=pg.form_for('rules');a=json.loads(part['fields']['part']);a['alerts'][0]['enabled']=False;pg,_=post(part,{'part':json.dumps(a)});assert '规则保存成功' in pg.text
  f=editor('/alerts?edit=new');pg,_=post(f,{'op':'save_entity','id':'general_high','enabled':'true','parser_id':'','device_type':'WAF','policy_id':'high','template_id':'standard_event','device_group':'','device_id':''});assert '规则保存成功' in pg.text and 'general_high' in pg.text
  f=editor('/alerts?edit=copy&id=general_high');pg,_=post(f,{'op':'save_entity','id':'core_critical','enabled':'true','policy_id':'high','device_group':'core','conditions':'event_kind | eq | attack\nseverity_rank | gte | 4'});assert '规则保存成功' in pg.text
  for sample,expected in [((P/'examples/waf-json-demo.log').read_text().strip(),0),((P/'examples/waf-json-demo.log').read_text().strip().replace('"high"','"critical"'),1)]:
   pg,_=get('/rules');f=next(x for x in pg.forms if x['action']=='/rules');pg,_=post(f,{'op':'preview','source':'192.0.2.31','sample':sample});assert '测试完成' in pg.text and re.search(r'告警规则命中数</small><br>'+str(expected)+r'</div>',pg.text),pg.text
  # A parser referenced by devices and rules cannot be deleted.
  f=editor('/parsers?edit=edit&id=waf_example');pg,_=post(f,{'op':'delete_entity'});assert '规则保存失败' in pg.text
  f=editor('/input?edit=edit&id=waf_b');pg,_=post(f,{'op':'delete_entity'});assert '规则保存成功' in pg.text and 'waf_b' not in pg.text
  assert 'http acceptance marker' in get('/logs?kind=unidentified')[0].text
  print('PASS actual device create/search/edit/delete, shared parser copy/delete/reference rejection, cross-parser alert form and group override preview, recent discovery')
  pg,_=get('/account');f=next(x for x in pg.forms if x['action']=='/password');pg,u=post(f,{'username':'admin','old':pw,'password':'Abc1234','confirm':'Abc1234'});assert '至少 8 个字符' in pg.text and u.endswith('/password');pg,u=post(f,{'username':'admin','old':pw,'password':'New12345','confirm':'New12346'});assert '两次输入' in pg.text;pg,u=post(f,{'username':'admin','old':pw,'password':'New12345','confirm':'New12345'});assert u.endswith('/login');pg,u=get('/config');assert u.endswith('/login');pg,u=post(pg.forms[0],{'username':'admin','password':'New12345'});assert '<h1>运行总览</h1>' in pg.text
  pg,u=post(next(x for x in pg.forms if x['action']=='/logout'),{});assert u.endswith('/login');assert get('/config')[1].endswith('/login')
  print('PASS actual UDP log page, dashboard isolation, 7-character rejection, mismatch rejection, 8-character password change, session invalidation, login and logout')
 finally:
  proc.terminate();proc.wait(timeout=40);assert proc.returncode==0,proc.stderr.read().decode()
