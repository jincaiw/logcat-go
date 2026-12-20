#!/usr/bin/env python3
"""Real browser regression for the compact, paginated log viewer."""
import datetime as dt, json, os, pathlib, re, socket, subprocess, sys, tempfile, time
from playwright.sync_api import sync_playwright

P=pathlib.Path(__file__).resolve().parents[1]
B=P/'bin/logcat-linux-amd64'
OLD=pathlib.Path(sys.argv[1]).resolve()
shots=P/'acceptance/screenshots'
shots.mkdir(parents=True,exist_ok=True)
def free(kind):
 with socket.socket(socket.AF_INET,kind) as s:
  s.bind(('127.0.0.1',0));return s.getsockname()[1]
def cmd(b,state,*args):
 return subprocess.check_output([str(b),'-state-dir',str(state),*args],text=True)
with tempfile.TemporaryDirectory() as d:
 state=pathlib.Path(d)/'state'
 pw=re.search(r'初始/重置密码: (\S+)',cmd(OLD,state,'-init'))[1]
 oldcred=(state/'admin.json').read_bytes()
 oldrules=(state/'rules.json').read_bytes()
 cfg=state/'config.json'
 wp=free(socket.SOCK_STREAM);up=free(socket.SOCK_DGRAM)
 c=json.loads(cfg.read_text());c.update(web_addr=f'127.0.0.1:{wp}',udp_port=up,max_connections=2,push_enabled=False)
 cfg.write_text(json.dumps(c));oldcfg=cfg.read_bytes()
 assert cmd(B,state,'-check-config') and oldcred==(state/'admin.json').read_bytes() and oldrules==(state/'rules.json').read_bytes() and oldcfg==cfg.read_bytes()
 p=subprocess.Popen([str(B),'-state-dir',str(state)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 start=time.monotonic()
 try:
  for _ in range(100):
   try:
    with socket.create_connection(('127.0.0.1',wp),timeout=.2):break
   except OSError:time.sleep(.05)
  else:raise AssertionError('launch failed')
  # Synthetic records only: legacy verbose and new compact stats, important errors,
  # short messages, long messages, and an unrecognized old record.
  today=dt.date.today().isoformat();prev=(dt.date.today()-dt.timedelta(days=1)).isoformat();empty=(dt.date.today()-dt.timedelta(days=2)).isoformat()
  logs=state/'logs'/'service';current=logs/f'logcat-{today}.log'
  deadline=time.monotonic()+2
  while not current.exists() and time.monotonic()<deadline:time.sleep(.05)
  assert current.exists()
  baseline=current.read_text()
  legacy='运行统计: map[UDP 接收:120 WAF 告警命中:2 WAF 解析成功:40 停止时未处理:0 关键字过滤:0 匹配冲突:0 原始日志写入失败:0 去重容量溢出:0 已处理告警:3 接收人失败:1 接收人成功:2 接收队列积压:0 推送失败:1 推送成功:2 推送未启用:0 未匹配:4 解析失败:1 解析成功:115 通知队列丢弃:0 通知队列积压:0 部分接收人成功:0 重复告警:5 队列丢弃:0 告警命中:3]'
  long='解析未成功：测试记录 '+('完整详情 ' * 40)+'<script>window.BAD=true</script>'
  lines=[]
  for i in range(130):
   stamp=f'{today}T12:{i//60:02}:{i%60:02}+08:00'
   body=legacy if i%6==0 else f'INFO synthetic-record-{i:03d}'
   lines.append(f'{stamp} [INFO] {body}')
  lines += [
   f'{today}T12:03:00+08:00 [INFO] LogCat 启动 UDP=0.0.0.0:9999 Web=0.0.0.0:8080 推送=false',
   f'{today}T12:08:00+08:00 [INFO] 运行统计: UDP 接收=120 · 解析成功=115 · 告警命中=3 · 推送成功=2 · 解析失败=1 · 未匹配=4 · 推送失败=1',
   f'{today}T12:08:05+08:00 [WARNING] {long}',
   f'{today}T12:08:06+08:00 [ERROR] 告警推送最终失败: synthetic-event',
   f'{today}T12:08:09+08:00 [INFO] 运行统计: UDP 接收=122 · 解析成功=117 · 告警命中=4 · 推送成功=3',
  ]
  current.write_text(baseline+'\n'.join(lines)+'\n')
  archive=logs/f'logcat-{today}.log.1';archive.write_text(f'{today}T11:00:00+08:00 [INFO] archived synthetic record\n')
  (logs/f'logcat-{prev}.log').write_text(f'{prev}T11:00:00+08:00 [INFO] historical latest record\n')
  (logs/f'logcat-{prev}.log.1').write_text(f'{prev}T10:00:00+08:00 [INFO] historical archive record\n')
  (logs.parent/'raw'/f'{today}.log').write_text('raw log marker one\nraw log marker two\n')
  (logs.parent/'error'/'error.log').write_text(f'{today}T12:08:06+08:00 [ERROR] {long}\n')
  with sync_playwright() as pl:
   br=pl.chromium.launch(executable_path=os.environ['CHROMIUM_PATH'],headless=True,args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
   pg=br.new_page(viewport={'width':1366,'height':907},locale='zh-CN')
   errors=[];pg.on('pageerror',lambda e:errors.append(str(e)))
   def go(path):pg.goto(f'http://127.0.0.1:{wp}'+path,wait_until='domcontentloaded')
   def shot(name):pg.screenshot(path=str(shots/(name+'.png')),full_page=True)
   go('/login');pg.locator('[name=username]').fill('admin');pg.locator('[name=password]').fill(pw);pg.get_by_role('button',name='登录',exact=True).click()
   assert '运行总览' in pg.title()
   go('/logs')
   assert '日志查看' in pg.title() and pg.locator('#logs h2').inner_text()=='服务日志'
   assert pg.locator('#logs .log-table tbody tr').count()==100
   assert '推送成功 3' in pg.locator('.log-summary').first.inner_text()
   assert 'map[' not in pg.locator('.log-summary').filter(has_text='运行统计').first.inner_text()
   controls=pg.locator('#log-filter input:not([type=hidden]),#log-filter select,#log-filter button')
   rects=[controls.nth(i).bounding_box() for i in range(controls.count())]
   assert len(rects)==4 and max(r['y']+r['height'] for r in rects)-min(r['y']+r['height'] for r in rects)<=1,rects
   assert max(r['height'] for r in rects)-min(r['height'] for r in rects)<=1,rects
   assert pg.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
   assert pg.locator('.log-entry[open]').count()==0
   assert pg.locator('.log-table tbody tr').first.bounding_box()['height']<=44
   shot('174-service-desktop')
   row=pg.locator('.log-entry').filter(has_text='解析未成功：测试记录').first
   row.locator('summary').click()
   assert row.locator('pre').is_visible() and '<script>window.BAD=true</script>' in row.locator('pre').inner_text()
   assert not pg.evaluate('Boolean(window.BAD)')
   shot('174-expanded')
   row.locator('summary').click();assert not row.locator('pre').is_visible()
   pg.get_by_role('link',name='更早一页').click()
   assert 'synthetic-record-001' in pg.locator('#logs').inner_text()
   assert pg.get_by_role('button',name='更早一页').is_disabled()
   pg.get_by_role('link',name='更新一页').click()
   assert '推送成功 3' in pg.locator('.log-summary').first.inner_text()
   pg.locator('[name=size]').select_option('50');pg.get_by_role('button',name='查看',exact=True).click()
   assert pg.locator('.log-table tbody tr').count()==50
   pg.locator('[name=file]').select_option(archive.name);pg.get_by_role('button',name='查看',exact=True).click()
   assert 'archived synthetic record' in pg.locator('.log-summary').first.inner_text()
   pg.locator('[name=date]').fill(prev)
   assert pg.locator('[name=file]').is_disabled() and '查看后加载文件' in pg.locator('[name=file]').inner_text()
   pg.get_by_role('button',name='查看',exact=True).click()
   assert pg.locator('[name=date]').input_value()==prev and pg.locator('[name=size]').input_value()=='50' and pg.locator('[name=file]').input_value()==f'logcat-{prev}.log'
   assert 'historical latest record' in pg.locator('.log-summary').first.inner_text()
   pg.locator('[name=date]').fill(empty);pg.get_by_role('button',name='查看',exact=True).click()
   assert '所选范围暂无日志' in pg.locator('[role=status]').inner_text()
   assert pg.get_by_role('button',name='更早一页').is_disabled() and pg.get_by_role('button',name='更新一页').is_disabled()
   shot('174-empty')
   go(f'/logs?kind=service&date={today}&file=logcat-{today}.log.99&end=5')
   assert '原选文件已不存在或已轮转' in pg.locator('[role=status]').inner_text() and '推送成功 3' in pg.locator('.log-summary').first.inner_text()
   r=pg.request.get(f'http://127.0.0.1:{wp}/logs?file=../admin.json');assert r.status==400
   go(f'/logs?kind=raw&date={today}');assert pg.locator('#logs pre').inner_text()=='raw log marker one\nraw log marker two\n'
   go('/logs?kind=error');assert pg.locator('[name=date]').count()==0 and pg.locator('.log-level.error').count()==1
   go('/logs?kind=unidentified');assert '设备识别诊断' in pg.locator('#logs').inner_text()
   go('/logs');pg.set_viewport_size({'width':390,'height':844})
   assert pg.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
   assert pg.locator('.log-table tbody tr').first.bounding_box()['height']<86
   shot('174-service-mobile')
   # Mobile interaction: page/filter controls remain functional.
   pg.locator('[name=size]').select_option('200');pg.get_by_role('button',name='查看',exact=True).click();assert pg.locator('[name=size]').input_value()=='200'
   assert pg.evaluate('document.documentElement.scrollWidth<=innerWidth+1') and not errors,errors
   br.close()
  # A real running service remains silent through first 30-second maintenance tick.
  time.sleep(max(0,32-(time.monotonic()-start)))
  assert '运行统计: map[' not in current.read_text().split('synthetic-event')[-1]
  assert current.read_text()=='\n'.join([baseline.rstrip('\n'),*lines])+'\n', 'unexpected 30s log output'
  p.terminate();p.wait(timeout=30)
  final=current.read_text().splitlines()[-1]
  assert 'LogCat 停止，最终运行统计: UDP 接收=0' in final and 'map[' not in final
  assert oldcred==(state/'admin.json').read_bytes() and oldrules==(state/'rules.json').read_bytes() and oldcfg==cfg.read_bytes()
  print('PASS real browser desktop 1366x907 and mobile 390x844; aligned 40px filters; compact one-line summaries; expand original with escaped HTML; newest first; 50/100/200 pagination; date resets old file and preserves page size; archive/empty/stale/invalid path; raw/error/diagnostic tabs; no JS errors; old v1.7.3 configuration/rules/credentials unchanged; no 30s idle stats spam; final compact snapshot')
 finally:
  if p.poll() is None:p.terminate();p.wait(timeout=30)
