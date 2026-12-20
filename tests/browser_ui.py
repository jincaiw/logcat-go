#!/usr/bin/env python3
"""Native Chromium smoke test on an already running ISOLATED test instance, not production.
Requires playwright and Chromium. Never alters settings or sends notifications.
Usage: TEST_PASSWORD=... python tests/browser_ui.py http://127.0.0.1:18080
"""
import os, sys
from playwright.sync_api import sync_playwright
base=sys.argv[1].rstrip('/')
with sync_playwright() as p:
 b=p.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),headless=True,args=['--no-sandbox','--disable-dev-shm-usage'])
 try:
  pg=b.new_page();errors=[];pg.on('pageerror',lambda e: errors.append(str(e)))
  pg.goto(base+'/input');assert pg.locator('h1').inner_text()=='管理员登录'
  pg.locator('[name=username]').fill(os.environ.get('TEST_USERNAME','admin'));pg.locator('[name=password]').fill(os.environ['TEST_PASSWORD']);pg.get_by_role('button',name='登录',exact=True).click();assert pg.locator('h1').inner_text()=='运行总览'
  for path,title in {'/':'运行总览','/input':'设备接入','/parsers':'解析管理','/rules':'样本测试','/alerts':'告警管理','/notifications':'通知管理','/logs':'日志查看','/config':'系统设置','/account':'账号安全'}.items():
   pg.locator(f'nav a[href="{path}"]').click();assert pg.locator('h1').inner_text()==title
  pg.goto(base+'/alerts?edit=new');assert pg.locator('#entity-editor').get_by_role('button',name='打开可视化编辑').count()>0
  pg.locator('.account-menu summary').click();pg.get_by_role('button',name='退出登录').click();pg.goto(base+'/config');assert pg.locator('h1').inner_text()=='管理员登录';assert not errors,errors
  print('PASS native Chromium navigation, authenticated routes, embedded JS and logout')
 finally:b.close()
