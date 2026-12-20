#!/usr/bin/env python3
"""Chromium content bridge: renders real HTTP HTML, uses DOM clicks/FormData, sends form submissions to real local Go server. No direct browser networking; not a native navigation/CSP/cookie test."""
import json, pathlib, requests, sys, time, socket
from urllib.parse import urljoin, urlsplit
from playwright.sync_api import sync_playwright
D=pathlib.Path(__file__).resolve().parents[1]
BASE=sys.argv[1] if len(sys.argv)>1 else 'http://127.0.0.1:18080'
PW=__import__('os').environ['TEST_PASSWORD']; s=requests.Session();s.trust_env=False
js=(D/'src/admin.js').read_text(); ss=D/'acceptance/screenshots'; ss.mkdir(exist_ok=True)
paths={'/':'01-dashboard','/input':'02-devices','/parsers':'03-parsers','/alerts':'04-alerts','/notifications':'05-notifications','/rules':'06-sample','/logs':'07-logs','/config':'08-settings','/account':'09-account'}
errors=[];steps=[]
with sync_playwright() as p:
 b=p.chromium.launch(executable_path='/usr/bin/chromium',headless=True,args=['--no-sandbox','--disable-dev-shm-usage']);pg=b.new_page(viewport={'width':1440,'height':1000});pg.set_default_timeout(3500)
 pg.on('pageerror',lambda e: errors.append(str(e)));pg.on('dialog',lambda d:d.accept())
 def show(resp):
  assert resp.status_code==200,(resp.status_code,resp.text[:150]);html=resp.text.replace('<script src="/assets/admin.js" defer></script>','').replace('</body>','<script>'+js+'</script></body>');
  pg.set_content(html,wait_until='domcontentloaded');pg.evaluate('''()=>{window.__nav=null;document.addEventListener('submit',e=>{if(e.defaultPrevented)return;e.preventDefault();const f=e.target;const fd=new FormData(f,e.submitter);window.__nav={method:f.method,path:f.getAttribute('action')||'',data:[...fd]}});document.addEventListener('click',e=>{const a=e.target.closest('a[href]');if(a&&a.getAttribute('href').startsWith('/')){e.preventDefault();window.__nav={method:'get',path:a.getAttribute('href'),data:[]}}});}''');return resp
 def go(path):return show(s.get(urljoin(BASE,path),timeout=8))
 def click(loc):
  pg.evaluate('window.__nav=null');loc.click();d=pg.evaluate('window.__nav');assert d is not None,'no navigation/submission';u=urljoin(BASE,d['path']);assert urlsplit(u).netloc==urlsplit(BASE).netloc
  return show(s.post(u,data=d['data'],timeout=8) if d['method']=='post' else s.get(u,params=d['data'],timeout=8))
 def btn(text,root=None):return (root or pg).get_by_role('button',name=text,exact=True)
 def snap(name):pg.screenshot(path=str(ss/(name+'.png')),full_page=True,timeout=15000)
 def ok(msg):steps.append(msg);print('PASS '+msg,flush=True)
 def msg(substr):assert substr in pg.locator('.message').inner_text(),pg.locator('.message').inner_text()
 def fill(name,val,root=None):(root or pg).locator(f'[name="{name}"]').fill(str(val))
 def editor():return pg.locator('#entity-editor form').first
 def save():return click(btn('保存',editor()))
 def open_detail(text):pg.get_by_text(text,exact=True).click()
 go('/input');assert pg.locator('h1').inner_text()=='管理员登录';snap('00-login');fill('username','admin');fill('password',PW);click(btn('登录'));assert pg.locator('h1').inner_text()=='运行总览';ok('login, protected route redirect')
 for path,name in paths.items():
  click(pg.locator(f'nav a[href="{path}"]'));assert pg.locator(f'nav a[href="{path}"]').get_attribute('aria-current')=='page';assert pg.locator('h1').inner_text();snap(name)
 ok('9 routes via navigation and desktop screenshots')
 # actual interactive editor
 go('/input');click(pg.get_by_role('link',name='新增设备',exact=True));ed=editor();fill('id','test_waf',ed);fill('name','测试设备',ed);fill('ip','192.0.2.77',ed);fill('type','WAF',ed);fill('group','测试分组',ed);ed.get_by_role('checkbox',name='waf_example',exact=False).check();snap('10-device-create');save();msg('规则保存成功');assert '测试设备' in pg.locator('tbody').inner_text()
 fill('q','测试设备');click(btn('搜索'));assert '测试设备' in pg.locator('tbody').inner_text() and '互联网 WAF' not in pg.locator('tbody').inner_text();click(pg.get_by_role('link',name='清除',exact=True));assert '互联网 WAF' in pg.locator('tbody').inner_text()
 click(pg.locator('a[href="/input?edit=edit&id=test_waf"]'));fill('name','测试设备-已修改',editor());save();msg('规则保存成功');assert '测试设备-已修改' in pg.locator('tbody').inner_text()
 go('/input?edit=copy&id=test_waf');fill('id','test_copy',editor());fill('ip','192.0.2.77',editor());save();msg('规则保存失败');fill('ip','192.0.2.78',editor());save();msg('规则保存成功');ok('device create/search/edit/copy, duplicate IP rejection')
 go('/parsers?edit=copy&id=waf_example');ed=editor();fill('id','waf_test_copy',ed);vis=ed.locator('label:has(textarea[name="match"])');vis.get_by_role('button',name='打开可视化编辑').click();vis.get_by_role('button',name='新增一行').click();row=vis.locator('.rule-row').last;row.get_by_role('textbox',name='字段').fill('log_type');row.get_by_role('combobox',name='操作符').select_option('exists');vis.get_by_role('button',name='应用到草稿').click();assert 'log_type' in ed.locator('[name=match]').input_value();mapv=ed.locator('label:has(textarea[name=mapping])');mapv.get_by_role('button',name='打开可视化编辑').click();snap('11-parser-edit');mapv.get_by_role('button',name='取消').click();save();msg('规则保存成功');go('/parsers?edit=edit&id=waf_example');open_detail('删除此项（需确认）');click(pg.get_by_role('button',name='确认删除 waf_example'));msg('规则保存失败');go('/parsers?edit=edit&id=waf_test_copy');open_detail('删除此项（需确认）');click(pg.get_by_role('button',name='确认删除 waf_test_copy'));msg('规则保存成功');ok('parser visual conditions and mapping cancel, copy, delete, reference protection')
 go('/alerts?edit=new');ed=editor();fill('id','test_policy',ed);ed.locator('[name=enabled]').select_option('true');fill('device_type','WAF',ed);ed.locator('[name=device_group]').select_option('测试分组');ed.locator('[name=device_id]').select_option('test_waf');assert ed.locator('[name=device_group]').input_value()=='';fill('policy_id','security_high',ed);v=ed.locator('label:has(textarea[name=conditions])');v.get_by_role('button',name='打开可视化编辑').click();v.locator('.rule-row').last.get_by_role('textbox',name='值').fill('4');snap('12-alert-edit');v.get_by_role('button',name='应用到草稿').click();save();msg('规则保存成功');ok('alert scope selection, condition edit, save')
 go('/rules');btn('WAF 攻击样本').click();fill('source','192.0.2.77');click(btn('仅测试，不推送'));msg('测试完成');assert '告警规则命中数' in pg.locator('main').inner_text();assert '标准事件与拟生成告警' in pg.locator('main').inner_text();assert pg.get_by_text('告警规则命中数',exact=True).locator('..').inner_text().endswith('0')
 go('/rules');btn('WAF 攻击样本').click();click(btn('仅测试，不推送'));msg('测试完成');assert pg.get_by_text('告警规则命中数',exact=True).locator('..').inner_text().endswith('1');snap('13-sample-result');go('/rules');btn('WAF 访问样本').click();click(btn('仅测试，不推送'));assert pg.get_by_text('告警规则命中数',exact=True).locator('..').inner_text().endswith('0');ok('actual Go sample: device override, high attack vs normal access')
 go('/parsers');open_detail('高级解析规则 JSON');part=pg.locator('textarea[name=part]');data=json.loads(part.input_value());part.fill(json.dumps(data,ensure_ascii=False));click(btn('校验并热更新'));msg('规则保存成功');go('/notifications');part=pg.locator('textarea[name=part]');data=json.loads(part.input_value());data[0]['title']='演示告警 {{.event_name}}';part.fill(json.dumps(data,ensure_ascii=False));click(btn('校验并热更新'));msg('规则保存成功');pg.locator('[name=confirm_send]').check();click(btn('发送测试通知'));msg('测试发送成功');ok('advanced JSON, template save and local HTTP notification test')
 # All three supported formats through actual server preview, without changing saved rules.
 for fmt in ('json','kv','regex'):
  go('/rules');open_detail('完整规则草稿（高级）');fill('rules',(D/'examples'/f'rules-waf-{fmt}-demo.json').read_text());fill('source','192.0.2.20');fill('sample',(D/'examples'/f'waf-{fmt}-demo.log').read_text().strip());click(btn('仅测试，不推送'));msg('测试完成');assert pg.get_by_text('告警规则命中数',exact=True).locator('..').inner_text().endswith('1'),fmt
 go('/rules');open_detail('完整规则草稿（高级）');original=pg.locator('[name=rules]').input_value();fill('rules','{bad');click(btn('保存完整规则'));msg('规则校验失败');go('/rules');open_detail('完整规则草稿（高级）');assert pg.locator('[name=rules]').input_value()==original;click(btn('保存完整规则'));msg('规则保存成功');ok('JSON/KV/Regex real sample previews, full draft invalid rejection and save')
 go('/parsers');row=pg.locator('tr').filter(has_text='waf_example');click(row.get_by_role('button',name='停用',exact=True));msg('规则保存成功');row=pg.locator('tr').filter(has_text='waf_example');click(row.get_by_role('button',name='启用',exact=True));msg('规则保存成功');go('/alerts');row=pg.locator('tr').filter(has_text='test_policy');click(row.get_by_role('button',name='停用',exact=True));msg('规则保存成功');row=pg.locator('tr').filter(has_text='test_policy');click(row.get_by_role('button',name='启用',exact=True));msg('规则保存成功');ok('parser and alert toggles')
 for path,summary in [('/parsers','旧版内置解析器兼容设置'),('/alerts','旧版内置告警阈值与过滤'),('/notifications',None),('/config',None)]:
  go(path);
  if summary:open_detail(summary)
  click(btn('保存'));msg('配置保存成功')
 ok('all four remaining configuration forms')
 go('/config');fill('udp_port',str(int(sys.argv[2])+1));click(btn('保存'));msg('配置保存成功');assert '尚未生效' in pg.locator('main').inner_text();fill('udp_port','0');assert not pg.locator('[name=udp_port]').evaluate('(e)=>e.checkValidity()');ok('config save, pending restart, invalid numeric field')
 # Verify real UDP and history/diagnostics, all layout widths
 sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);sock.sendto(b'prototype-browser-udp-marker',('127.0.0.1',int(sys.argv[2]) if len(sys.argv)>2 else 19999));sock.close();time.sleep(.25);go('/logs?kind=raw');assert 'prototype-browser-udp-marker' in pg.locator('pre').inner_text();go('/logs?kind=unidentified');assert 'prototype-browser-udp-marker' in pg.locator('main').inner_text();go('/logs?kind=error');assert pg.locator('h1').inner_text()=='日志查看';ok('actual UDP storage, raw/error/diagnostic log views')
 # clean test entities (alert before device)
 go('/alerts?edit=edit&id=test_policy');open_detail('删除此项（需确认）');click(pg.get_by_role('button',name='确认删除 test_policy'));msg('规则保存成功');go('/input?edit=edit&id=test_copy');open_detail('删除此项（需确认）');click(pg.get_by_role('button',name='确认删除 test_copy'));msg('规则保存成功');ok('alert/device delete')
 go('/account');fill('old',PW);fill('password','Abc1234');fill('confirm','Abc1234');# native minlength may prevent submit
 assert not pg.locator('[name=password]').evaluate('(e)=>e.checkValidity()');fill('password','Abc12345');fill('confirm','Abc12346');click(btn('保存账号与密码') if btn('保存账号与密码').count() else pg.locator('form[action="/password"] button'));assert '两次输入' in pg.locator('.message').inner_text();fill('old',PW);fill('password','Abc12345');fill('confirm','Abc12345');click(pg.locator('form[action="/password"] button'));assert pg.locator('h1').inner_text()=='管理员登录';go('/config');assert pg.locator('h1').inner_text()=='管理员登录';fill('username','admin');fill('password','Abc12345');click(btn('登录'));assert pg.locator('h1').inner_text()=='运行总览';ok('7 char rejection, mismatch, 8 char change, old session invalidation and login')
 layout=0
 for width in (1440,768,390,320):
  pg.set_viewport_size({'width':width,'height':900})
  for path,name in paths.items():
   go(path);assert pg.evaluate('document.documentElement.scrollWidth <= innerWidth+1'),(width,path,pg.evaluate('document.documentElement.scrollWidth'));layout+=1
   if width==390 and path in ('/','/input','/account'):snap('mobile-'+name)
 ok(f'{layout}/36 responsive layout checks')
 edit_layout=0
 for width in (1440,768,390,320):
  pg.set_viewport_size({'width':width,'height':900})
  for path in ('/input?edit=new','/parsers?edit=new','/alerts?edit=new'):
   go(path);assert pg.evaluate('document.documentElement.scrollWidth <= innerWidth+1'),(width,path);edit_layout+=1
 ok(f'{edit_layout}/12 editor layout checks')
 pg.locator('.menu-switch').click();click(btn('退出登录'));go('/alerts');assert pg.locator('h1').inner_text()=='管理员登录';ok('logout and authentication gate');assert not errors,errors
 b.close()
print('PASS browser errors: 0')
