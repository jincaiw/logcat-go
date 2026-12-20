"""Run against an isolated native LogCat binary. Only synthetic samples appear in screenshots."""

import itertools
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from collections import Counter

from playwright.sync_api import expect, sync_playwright

exe = sys.argv[1]


def port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def captures(name):
    folder = os.environ["LOGCAT_QA_LOGS"]
    with zipfile.ZipFile(pathlib.Path(folder) / (name + "-log.zip")) as z:
        for member in z.infolist():
            if not member.filename.endswith(".txt"):
                continue
            with z.open(member) as raw:
                for line in raw:
                    if line.strip():
                        yield line.decode("utf-8", "replace").strip()


def verify_sample_page(pg, base, name, parser, lines):
    pg.goto(base + "/rules")
    form = pg.locator("#sample-test")
    manual = form.locator("[name=source]")
    device = form.locator("[name=device]")
    manual.fill("192.0.2.155")
    device.select_option(name.lower())
    expect(manual).to_have_attribute("readonly", "")
    device.select_option("")
    expect(manual).to_have_value("192.0.2.155")
    device.select_option(name.lower())
    form.locator("[name=parser]").select_option(parser)
    area = form.locator("[name=sample]")
    submit = form.locator("button[value=preview]")
    packet = next((x for x in lines if "|!alarm|!" in x), lines[0])
    # Paste with a clipboard newline. The page must retain single-packet diagnostics.
    area.fill(packet + "\n")
    submit.click()
    result = pg.locator("#sample-results")
    result.locator("details summary").click()
    summary = json.loads(result.locator("details pre").inner_text())
    assert not summary["push_enabled"]
    assert summary["event"]["parser_id"] == parser
    assert summary["status"] == ("parsed" if name == "ips" else "partial")
    area.fill("\n".join(lines))
    expect(result).to_be_hidden()
    submit.click()
    rows = result.locator("tbody tr")
    expect(rows).to_have_count(len(lines))
    status = Counter(rows.locator("td:nth-child(2)").all_text_contents())
    hits = sum(map(int, rows.locator("td:nth-child(4)").all_text_contents()))
    assert hits == (5 if name == "ips" else 0)
    assert (
        status
        == {
            "ips": {"解析成功": 32},
            "SkyEye": {"部分解析（报文截断）": 9, "策略过滤（非 alarm）": 23},
            "waf": {"部分解析（报文截断）": 32},
        }[name]
    )
    print("sample page", name, dict(status), "decisions", hits)


def replay_sample_page(pg, name):
    stream = captures(name)
    counts = Counter()
    hits = 0
    while lines := list(itertools.islice(stream, 32)):
        pg.fill("#sample-test [name=sample]", "\n".join(lines))
        pg.click("#sample-test [value=preview]")
        rows = pg.locator("#sample-results tbody tr")
        expect(rows).to_have_count(len(lines))
        counts.update(rows.locator("td:nth-child(2)").all_text_contents())
        hits += sum(map(int, rows.locator("td:nth-child(4)").all_text_contents()))
        if sum(counts.values()) % 6400 == 0:
            print("page replayed", name, sum(counts.values()))
    print("page totals", name, dict(counts), hits)
    expected = {
        "ips": {"解析成功": 150, "部分解析（报文截断）": 1},
        "SkyEye": {"部分解析（报文截断）": 521, "策略过滤（非 alarm）": 29634},
        "waf": {"解析成功": 6329, "部分解析（报文截断）": 1299},
    }
    assert counts == expected[name] and hits == (26 if name == "ips" else 0)


def verify_navigation(pg, base):
    for width, height in ((1360, 930), (390, 844)):
        pg.set_viewport_size({"width": width, "height": height})
        for route in (
            "/",
            "/input",
            "/input?edit=new",
            "/parsers",
            "/parsers?edit=new",
            "/rules",
            "/alerts",
            "/notifications",
            "/logs?kind=unidentified",
            "/config",
            "/account",
        ):
            response = pg.goto(base + route)
            assert response.ok and pg.url == base + route and "LogCat" in pg.title()
            assert pg.locator("main").inner_text().strip()
            assert not pg.locator("vite-error-overlay,nextjs-portal").count()
            assert pg.evaluate("document.documentElement.scrollWidth<=innerWidth+1"), (
                width,
                route,
            )
    pg.set_viewport_size({"width": 1360, "height": 930})
    print("PASS navigation, desktop and mobile")


def verify_parser_views(pg, base, output):
    header = pg.locator("main > .pagehead")
    back = header.get_by_role("link", name="返回解析器列表")
    table = pg.locator("#parsers > .tablewrap")
    editor = pg.locator("#entity-editor")

    def check_list():
        expect(table).to_be_visible()
        expect(pg.locator("#parsers > .pagehead a")).to_have_text(["新增解析器"])
        expect(editor).to_have_count(0)
        expect(back).to_have_count(0)

    def check_editor(title):
        expect(header.locator("h1")).to_have_text(title)
        expect(editor).to_be_visible()
        expect(table).to_have_count(0)
        expect(pg.locator("#parsers .entity-actions, #parsers .pagehead")).to_have_count(0)
        expect(back).to_be_in_viewport()
        assert pg.evaluate("document.documentElement.scrollWidth<=innerWidth+1")

    for width, height in ((1135, 892), (390, 844)):
        pg.set_viewport_size({"width": width, "height": height})
        pg.goto(base + "/parsers")
        check_list()
        pg.screenshot(path=output / f"parser-list-{width}.png")
        pg.get_by_role("link", name="新增解析器").click()
        expect(pg.locator("#lab-samples")).to_be_focused()
        expect(pg.locator("#lab-template")).to_be_visible()
        check_editor("新增解析器")
        pg.screenshot(path=output / f"parser-editor-{width}.png")
        back.click()
        check_list()
        pg.goto(base + "/parsers?edit=new#lab-template")
        expect(pg.locator("#lab-template")).to_be_focused()
        check_editor("新增解析器")
        back.click()
        for mode, title in (("edit", "编辑解析器"), ("copy", "复制解析器")):
            pg.click(f'a[href="/parsers?edit={mode}&id=ips"]')
            check_editor(title)
            editor.get_by_role("link", name="取消").click()
            check_list()

    pg.set_viewport_size({"width": 1360, "height": 930})
    pg.get_by_role("link", name="新增解析器").click()
    expect(pg.locator("#lab-samples")).to_be_focused()
    pg.fill("#entity-editor [name=id]", "bad id")
    pg.fill("#entity-editor [name=device_type]", "Demo")
    pg.click("#entity-editor [value=save_entity]")
    expect(pg.locator("main .message.error")).to_be_visible()
    check_editor("新增解析器")
    expect(editor.locator("[name=id]")).to_have_value("bad id")
    back.click()
    check_list()
    print("PASS separate parser list and editor, navigation and validation")


def verify_device_views(pg, base, output):
    editor = pg.locator("#input #entity-editor")
    back = pg.get_by_role("link", name="返回设备列表")
    selected = editor.locator("[name=parser_ids]")

    def check_list():
        expect(pg.locator("#device-query")).to_be_visible()
        expect(pg.locator("#input > .tablewrap")).to_be_visible()
        expect(editor).to_have_count(0)
        expect(back).to_have_count(0)

    def check_editor(title):
        expect(pg.locator("main h1")).to_have_text(title)
        expect(editor).to_be_visible()
        expect(back).to_be_in_viewport()
        expect(
            pg.locator("#input .pagehead, #device-query, #input .tablewrap")
        ).to_have_count(0)
        assert pg.evaluate("document.documentElement.scrollWidth<=innerWidth+1")

    for width, height in ((1135, 892), (390, 844)):
        pg.set_viewport_size({"width": width, "height": height})
        pg.goto(base + "/input")
        check_list()
        pg.get_by_role("link", name="新增设备").click()
        check_editor("新增设备")
        pg.screenshot(path=output / f"device-new-{width}.png", full_page=True)
        back.click()
        check_list()
        for mode, title in (("edit", "编辑设备"), ("copy", "复制设备")):
            pg.click(f'a[href="/input?edit={mode}&id=fw"]')
            check_editor(title)
            # The wizard linked its saved parser to fw alongside IPS.
            expect(selected).to_have_values(["ips", "parser_0001"])
            expect(editor.locator("[name=ip]")).to_have_value(
                "192.0.2.10" if mode == "edit" else ""
            )
            editor.get_by_role("link", name="取消").click()
            check_list()

    pg.set_viewport_size({"width": 1360, "height": 930})
    pg.get_by_role("link", name="新增设备").click()
    editor.locator("[name=name]").fill("测试接入设备")
    editor.locator("[name=type]").fill("IPS")
    ip = editor.locator("[name=ip]")
    ip.fill("192.0.2.10")
    save = editor.locator("[value=save_entity]")
    save.click()
    expect(editor).to_contain_text("请至少关联一个解析器")
    editor.get_by_role("searchbox").fill("ips")
    editor.get_by_role("checkbox", name="ips").check()
    save.click()
    expect(pg.locator("main .message.error")).to_be_visible()
    check_editor("新增设备")
    expect(selected).to_have_values(["ips"])
    ip.fill("192.0.2.120")
    save.click()
    check_list()
    expect(pg.locator("#input tbody")).to_contain_text("测试接入设备")
    print("PASS device views, validation, parser selection and save")


def verify_alert_notification_views(pg, base, output):
    alerts = "/alerts"
    channels = "/notifications"
    templates = channels + "?tab=templates"
    header = pg.locator("main > .pagehead")
    editor = pg.locator("main .editor")
    back = header.get_by_role("link")
    pages = (
        (alerts, "#alerts", "新增告警规则", "告警规则", "logcat_safeline_high"),
        (channels, "#channels", "新增渠道", "推送渠道", "default"),
        (templates, "#templates", "新增模板", "通知模板", "standard_event"),
    )

    def check_form(title, name):
        expect(header.locator("h1")).to_have_text(title)
        expect(back).to_have_text("返回" + name + "列表")
        expect(back).to_be_in_viewport()
        expect(editor).to_be_visible()
        expect(
            pg.locator("main .tablewrap, #rule-search, .push-head, main .log-tabs")
        ).to_have_count(0)
        assert pg.evaluate("document.documentElement.scrollWidth<=innerWidth+1")

    def check_list(path, section):
        expect(pg).to_have_url(base + path)
        expect(pg.locator(section + " > .tablewrap")).to_be_visible()
        expect(editor).to_have_count(0)
        expect(pg.locator(section + " > .pagehead .btn")).to_have_count(1)
        expect(pg.locator(".push-head")).to_have_count(1 if path == channels else 0)
        assert pg.evaluate("document.documentElement.scrollWidth<=innerWidth+1")

    for width, height in ((1135, 892), (390, 844)):
        pg.set_viewport_size({"width": width, "height": height})
        for path, section, add, name, key in pages:
            pg.goto(base + path)
            check_list(path, section)
            pg.screenshot(path=output / f"{section[1:]}-list-{width}.png")
            pg.get_by_role("link", name=add, exact=True).click()
            check_form("新增" + name, name)
            pg.screenshot(path=output / f"{section[1:]}-new-{width}.png", full_page=True)
            back.click()
            check_list(path, section)
            for mode, title in (("edit", "编辑"), ("copy", "复制")):
                if path == channels:
                    href = f"{path}?channel={key}" + ("&copy=1" if mode == "copy" else "")
                else:
                    href = f"{path.split('?')[0]}?edit={mode}&id={key}"
                pg.locator(f'{section} a[href="{href}"]').click()
                check_form(title + name, name)
                if mode == "copy" and path != templates:
                    expect(editor.locator("[name=enabled]")).to_have_value("false")
                editor.get_by_role("link", name="取消", exact=True).click()
                check_list(path, section)
        pg.goto(base + "/alerts?edit=edit&id=legacy:ips#entity-editor")
        expect(header.locator("h1")).to_contain_text("编辑内置策略")
        expect(editor.locator("[name=ips_min]")).to_be_visible()
        expect(back).to_be_in_viewport()
        pg.goto(base + "/notifications?channel=#channels")
        check_form("新增推送渠道", "推送渠道")
        pg.goto(base + "/rules")
        expect(header.get_by_role("link")).to_have_count(0)
        pg.select_option("#sample-example", "ips")
        expect(pg.locator("textarea.sample")).not_to_have_value("")
        pg.screenshot(path=output / f"samples-{width}.png")
        assert pg.evaluate("document.documentElement.scrollWidth<=innerWidth+1")

    pg.set_viewport_size({"width": 1135, "height": 892})
    for path, section, add, name, _ in pages:
        pg.goto(base + path)
        pg.get_by_role("link", name=add, exact=True).click()
        field = editor.locator("[name=channel_id]" if path == channels else "[name=id]")
        editor.locator("[name=name]").fill("演示" + name)
        if path == channels:
            editor.locator("[name=endpoint]").fill("http://127.0.0.1:1/disabled")
            editor.locator("[name=redirect]").fill("http://127.0.0.1:1")
            editor.locator("[name=recipients]").fill("isolated")
            expect(editor.locator("[name=enabled]")).to_have_value("false")
        elif path == templates:
            editor.locator("[name=title]").fill("演示 {{.event_name}}")
            editor.locator("[name=content]").fill("设备 {{.device_name}}")
            expect(editor.locator(".template-grid pre")).to_contain_text("异常访问")
        else:
            editor.locator("[name=conditions]").fill("severity_rank | gte | 3")
            editor.locator("[name=enabled]").select_option("false")
            editor.get_by_text("接收人与预览", exact=True).first.click()
            expect(editor.locator(".delivery-line pre").first).to_contain_text("示例数据")
        field.fill("default" if path == channels else "bad id")
        save = editor.get_by_role("button", name="保存", exact=True)
        save.click()
        expect(pg.locator("main .message.error")).to_be_visible()
        check_form("新增" + name, name)
        expect(editor.locator("[name=name]")).to_have_value("演示" + name)
        field.fill("qa_view")
        save.click()
        check_list(path, section)
        expect(pg.locator(section + " tbody")).to_contain_text("演示" + name)
        if path != channels:
            pg.locator(f'{section} a[href$="?delete=qa_view"]').click()
            expect(pg.locator("#delete-panel")).to_be_visible()
            expect(pg.locator("main .tablewrap, .push-head")).to_have_count(0)
            pg.locator("#delete-panel").get_by_role("link", name="取消").click()
            check_list(path, section)
    pg.get_by_role("link", name="刷新页面").click()
    check_list(templates, "#templates")
    pg.get_by_role("link", name="管理历史型号绑定").click()
    expect(pg.locator(".push-head")).to_have_count(0)
    pg.get_by_role("textbox", name="搜索设备型号").fill("Demo")
    pg.locator("#models button.secondary").click()
    pg.locator("#models").get_by_role("link", name="清除").click()
    expect(pg).to_have_url(base + "/notifications?tab=models")
    expect(pg.locator("#models [name=q]")).to_have_value("")
    pg.goto(base + "/notifications?channel=missing")
    expect(pg.locator("main .message.error")).to_contain_text("推送渠道不存在")
    expect(editor).to_have_count(0)
    pg.goto(base + "/notifications?channel=default&copy=1")
    editor.locator("[name=channel_id]").fill("qa_view")
    editor.get_by_role("button", name="保存", exact=True).click()
    expect(pg.locator("main .message.error")).to_be_visible()
    check_form("复制推送渠道", "推送渠道")
    expect(editor.locator("[name=enabled]")).to_have_value("false")
    print("PASS alerts, channels, templates, save, validation, cancellation and search")


def verify_management(pg, base, output, rules, path):
    pg.goto(base + "/input")
    pg.fill("#device-query", "192.0.2.10")
    pg.press("#device-query", "Enter")
    expect(pg.locator("main")).to_contain_text("演示防火墙")
    expect(pg.locator("main")).not_to_contain_text("192.0.2.23")
    pg.goto(base + "/alerts")
    pg.fill("#rule-search input", "ips")
    visible = pg.locator("#alerts tbody tr:visible")
    assert visible.count() > 0
    pg.fill("#rule-search input", "no-such-rule-qa-check")
    assert visible.count() == 0
    pg.fill("#rule-search input", "")
    assert visible.count() > 0
    pg.goto(base + "/notifications")
    pg.click("#enable-push")
    expect(pg.locator("#push-confirm")).to_be_visible()
    pg.get_by_role("button", name="取消", exact=True).first.click()
    expect(pg.locator("#push-confirm")).to_be_hidden()
    assert not json.loads(path.read_text())["push_enabled"]
    pg.goto(base + "/rules")
    for key in ["skyeye", "ips", "attack", "access"]:
        pg.select_option("#sample-example", key)
        pg.click("#sample-test [value=preview]")
        expect(pg.locator("#sample-results .info")).to_be_visible()
        wanted = {
            "skyeye": "skyeye",
            "ips": "ips",
            "access": "logcat_safeline",
            "attack": "logcat_safeline",
        }
        assert wanted[key] in pg.locator("#sample-results .info").inner_text()
    pg.fill("#sample-test [name=sample]", "")
    expect(pg.locator("#sample-results")).to_be_hidden()
    pg.select_option("#sample-example", "skyeye")
    demo = pg.input_value("#sample-test [name=sample]")
    pg.fill(
        "#sample-test [name=sample]",
        demo + "\n" + demo.replace("|!alarm|!", "|!access|!"),
    )
    pg.click("#sample-test [value=preview]")
    expect(pg.locator("#sample-results tbody tr")).to_have_count(2)
    expect(pg.locator("#sample-results tbody tr").first).to_contain_text("部分解析")
    expect(pg.locator("#sample-results tbody tr").last).to_contain_text("策略过滤")
    pg.locator("#sample-test").evaluate("(el)=>el.scrollIntoView()")
    pg.screenshot(path=output / "batch.png")
    pg.set_viewport_size({"width": 390, "height": 844})
    pg.locator("#sample-results").evaluate("(el)=>el.scrollIntoView()")
    pg.locator("#sample-results").screenshot(path=output / "batch-mobile.png")
    assert pg.evaluate("document.documentElement.scrollWidth<=innerWidth+1")
    pg.set_viewport_size({"width": 1360, "height": 930})
    if os.getenv("LOGCAT_QA_LOGS"):
        before = rules.read_bytes()
        pg.goto(base + "/parsers?edit=copy&id=ips")
        pg.wait_for_selector("#lab-detect")
        assert pg.input_value("#entity-editor [name=fallback_only]") == "true"
        pg.select_option("[name=attach_device]", "ips")
        pg.select_option("#entity-editor [name=enabled]", "true")
        pg.fill("#lab-samples", "\n".join(itertools.islice(captures("ips"), 32)))
        pg.click("#lab-trial")
        expect(pg.locator("#lab-impact")).to_contain_text("减少 0")
        pg.select_option("#entity-editor [name=fallback_only]", "false")
        expect(pg.locator("#lab-impact")).to_contain_text("减少 5")
        expect(pg.locator("#lab-review")).to_be_disabled()
        pg.click("#entity-editor [value=save_entity]")
        expect(pg.locator("#lab-impact")).to_contain_text("减少 5")
        assert before == rules.read_bytes()
    print("PASS search, notification cancellation, samples, clipboard, loss guard")


def replay(pg, base, name, parser):
    # Exercise the real controls and count only rendered results.
    pg.goto(base + "/parsers?edit=new")
    pg.wait_for_selector("#lab-detect")
    pg.select_option("[name=attach_device]", name.lower())
    rows = pg.locator("#lab-results details > summary")
    counts = Counter()
    total = 0
    stream = captures(name)
    while batch := list(itertools.islice(stream, 32)):
        pg.fill("#lab-samples", "\n".join(batch))
        pg.click("#lab-detect")
        pg.locator(f'button[data-parser="{parser}"]').first.click()
        pg.wait_for_selector("#lab-impact")
        assert pg.locator("#lab-reuse").is_disabled()
        titles = rows.all_text_contents()
        assert len(titles) == len(batch), (name, total, len(titles))
        for title in titles:
            direct = title.split("单独 ")[1].split(" /")[0]
            if direct == "策略过滤":
                assert name == "SkyEye" and "自动 未匹配" in title
            else:
                assert (
                    direct in ("完整", "部分解析")
                    and f"自动 {direct} · {parser}" in title
                ), (name, total)
            counts[direct] += 1
            total += 1
        assert "减少 0" in pg.inner_text("#lab-impact") and "退化 0" in pg.inner_text(
            "#lab-impact"
        )
        if total % 3200 == 0:
            print("replayed", name, total)
    expected = {
        "ips": {"完整": 150, "部分解析": 1},
        "SkyEye": {"策略过滤": 29634, "部分解析": 521},
        "waf": {"完整": 6329, "部分解析": 1299},
    }
    print("full browser", name, total, dict(counts))
    assert counts == expected[name]


with tempfile.TemporaryDirectory() as d:
    output = pathlib.Path(os.environ.get("LOGCAT_QA_SHOTS", d))
    output.mkdir(parents=True, exist_ok=True)
    args = [exe, "-state-dir", d]
    env = {k: v for k, v in os.environ.items() if not k.startswith("LOGCAT_")}
    pw = re.search(
        r"初始/重置密码: (\S+)",
        subprocess.check_output(args + ["-init"], text=True, env=env),
    )[1]
    path = pathlib.Path(d) / "config.json"
    conf = json.loads(path.read_text())
    web = "127.0.0.1:" + str(port())
    base = "http://" + web
    udp = port(socket.SOCK_DGRAM)
    conf.update(
        web_addr=web,
        udp_ip="127.0.0.1",
        udp_port=udp,
        push_enabled=False,
        sendwbg_url="http://127.0.0.1:1/disabled",
        notes_ids=["isolated"],
        url_redirect="http://127.0.0.1:1",
    )
    path.write_text(json.dumps(conf))
    rules = path.parent / "rules.json"
    r = json.loads(rules.read_text())
    r["devices"] = [
        {
            "id": "fw",
            "name": "演示防火墙",
            "ip": "192.0.2.10",
            "type": "Firewall",
            "parser_ids": ["ips"],
        }
    ]
    for i, n in enumerate(["ips", "skyeye", "waf"]):
        r["devices"].append(
            {
                "id": n,
                "name": n,
                "ip": "192.0.2." + str(21 + i),
                "type": n,
                "parser_ids": ["system"],
            }
        )
    rules.write_text(json.dumps(r))
    server = subprocess.Popen(
        args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env
    )
    try:
        for _ in range(50):
            if server.poll() is not None:
                raise RuntimeError(server.stderr.read())
            try:
                urllib.request.urlopen(base + "/login")
                break
            except OSError:
                time.sleep(0.1)
        with sync_playwright() as p:
            b = p.chromium.launch(
                executable_path=os.environ.get("CHROMIUM_PATH"), headless=True
            )
            pg = b.new_context(viewport={"width": 1360, "height": 930}).new_page()
            pg.set_default_timeout(6000)
            errors = []
            pg.on("pageerror", lambda e: errors.append(str(e)))
            pg.on(
                "console",
                lambda e: (
                    errors.append(e.text) if e.type in ["error", "warning"] else None
                ),
            )
            pg.context.route(
                "**/*",
                lambda r: (
                    r.continue_() if r.request.url.startswith(base + "/") else r.abort()
                ),
            )
            pg.on("dialog", lambda dlg: dlg.accept())
            pg.goto(base + "/login")
            loc = pg.locator
            pg.fill("[name=username]", "admin")
            pg.fill("[name=password]", pw)
            pg.click('button:has-text("登录")')
            pg.goto(base + "/parsers")
            pg.get_by_role("link", name="新增解析器").click()
            expect(loc("#lab-template option")).to_have_count(7)
            print(pg.title(), pg.url)
            assert "解析管理" in pg.title()
            verify_navigation(pg, base)
            verify_parser_views(pg, base, output)
            for name, parser in zip(
                ["ips", "SkyEye", "waf"], ["ips", "skyeye", "logcat_safeline"]
            ):
                if not os.getenv("LOGCAT_QA_LOGS"):
                    break
                pg.goto(base + "/parsers?edit=new")
                lines = list(itertools.islice(captures(name), 32))
                pg.fill("#lab-samples", "\n".join(lines))
                pg.click("#lab-detect")
                select = loc('button[data-parser="' + parser + '"]')
                select.first.wait_for()
                assert loc(".lab-map").count() == 0
                select.first.click()
                pg.wait_for_selector("#lab-impact")
                assert loc("#lab-reuse").is_disabled()
                assert "source=" not in loc("#lab-register").get_attribute("href")
                register = pg.context.new_page()
                register.goto(base + loc("#lab-register").get_attribute("href"))
                expect(
                    register.locator("#entity-editor [name=parser_ids]")
                ).to_have_values([parser])
                register.close()
                pg.fill("#lab-ip", "192.0.2.155")
                pg.select_option("[name=attach_device]", "fw")
                pg.select_option("[name=attach_device]", "")
                expect(loc("#lab-ip")).to_have_value("192.0.2.155")
                pg.fill("#lab-ip", "bad")
                expect(loc("#lab-notice")).to_contain_text("请输入有效测试来源")
                expect(loc("#lab-back")).to_be_visible()
                pg.click("#lab-back")
                expect(loc("#entity-editor [name=id]")).to_be_visible()
                pg.select_option("[name=attach_device]", name.lower())
                select.first.click()
                expect(loc("#lab-reuse")).to_be_enabled()
                print(
                    "QA",
                    name,
                    len(lines),
                    loc("#lab-results strong").first.inner_text(),
                    loc("#lab-impact").inner_text(),
                )
                assert (
                    loc("#lab-results details").count() == 32
                    and "减少 0" in loc("#lab-impact").inner_text()
                )
                assert not loc("#entity-editor button[value=save_entity]").is_visible()
                pg.click("#lab-reuse")
                expect(loc("main")).to_contain_text("规则保存成功")
                saved = json.loads(rules.read_text())
                assert len(saved["parsers"]) == len(r["parsers"])
                assert next(d for d in saved["devices"] if d["id"] == name.lower())[
                    "parser_ids"
                ] == ["system", parser]
                verify_sample_page(pg, base, name, parser, lines)
                if os.getenv("LOGCAT_QA_SAMPLE_PAGE") == "1":
                    replay_sample_page(pg, name)
                if os.getenv("LOGCAT_QA_FULL") == "1":
                    replay(pg, base, name, parser)
            verify_management(pg, base, output, rules, path)
            pg.goto(base + "/parsers?edit=new")
            demo = '2026|!sensor|!log|!{"client":{"ip":"192.0.2.8"},"dst":"192.0.2.9","kind":"alarm","level":"high","name":"示例事件","action":"deny"}'
            pg.fill("#lab-samples", demo + "\n" + demo.replace("alarm", "access"))
            pg.click("#lab-detect")
            pg.wait_for_selector(".lab-group button")
            assert loc(".lab-group").count() == 2
            loc(".lab-group button").first.click()
            assert loc(".lab-convert input").count() == 3
            for checkbox in loc(".lab-convert input").all():
                checkbox.check()
            pg.click("#lab-suggestion button")
            expect(loc("#lab-results")).to_contain_text("severity_rank  3")
            assert (
                "event_kind  attack" in loc("#lab-results").inner_text()
                and "action  已阻断" in loc("#lab-results").inner_text()
            )
            assert "完整解析 1 / 2" in loc("#lab-results").inner_text()
            pg.evaluate("document.querySelector('#parser-lab').scrollIntoView()")
            pg.screenshot(path=output / "nested.png")
            print("PASS nested split, two groups, three conversions")
            pg.goto(base + "/parsers?edit=new")
            log = "attack_type=SQL注入;src=192.0.2.3;dst=192.0.2.11;level=high;action=deny"
            pg.fill("#lab-samples", log + "\n" + log.replace("SQL注入", "目录遍历"))
            pg.click("#lab-detect")
            pg.wait_for_selector(".lab-map select")
            assert loc('select[aria-label="映射 src"]').input_value() == "src_ip"
            assert (
                loc('select[aria-label="映射 attack_type"]').input_value()
                == "event_name"
            )
            pg.screenshot(path=output / "detect.png")
            pg.click("#lab-suggestion button")
            expect(loc("#lab-results")).to_contain_text("完整解析 2 / 2")
            pg.select_option("[name=attach_device]", "fw")
            pg.select_option("#entity-editor [name=enabled]", "true")
            expect(loc("#lab-results")).to_contain_text("自动 完整 · parser_0001")
            assert loc("[name=fallback_only]").input_value() == "true"
            pg.evaluate("document.querySelector('#parser-lab').scrollIntoView()")
            pg.screenshot(path=output / "tested.png")
            pg.set_viewport_size({"width": 390, "height": 844})
            pg.evaluate("document.querySelector('#parser-lab').scrollIntoView()")
            pg.screenshot(path=output / "mobile.png")
            assert pg.evaluate("document.documentElement.scrollWidth<=innerWidth")
            pg.set_viewport_size({"width": 1360, "height": 930})
            pg.click("#entity-editor button[value=save_entity]")
            expect(loc("main")).to_contain_text("规则保存成功")
            expect(loc("#entity-editor")).to_have_count(0)
            expect(loc("#parsers > .tablewrap")).to_be_visible()
            rule = json.loads(rules.read_text())
            assert "parser_0001" in rule["devices"][0]["parser_ids"]
            assert next(p for p in rule["parsers"] if p["id"] == "parser_0001")[
                "fallback_only"
            ]
            assert "SQL注入" not in rules.read_text()
            with pg.expect_download() as dl:
                pg.click('a[href="/parser-lab?export=parser_0001"]')
            pack = json.loads(dl.value.path().read_text())
            assert "source_ips" not in pack
            pg.goto(base + "/parsers?edit=edit&id=parser_0001")
            pg.fill("#lab-samples", log)
            pg.click("#lab-trial")
            pg.click('button:has-text("添加为脱敏回归用例")')
            pg.fill("#lab-version", "2")
            expect(loc("#lab-results")).to_contain_text("已通过回归用例")
            pg.click("#entity-editor button[value=save_entity]")
            expect(loc("main")).to_contain_text("规则保存成功")
            pg.goto(base + "/parsers?edit=edit&id=parser_0001")
            pg.click("#lab-previous")
            expect(loc("#lab-version")).to_have_value("1")
            pg.goto(base + "/parsers?edit=new")
            pg.wait_for_selector("#lab-template option:nth-child(7)", state="attached")
            pg.set_input_files("#lab-file", dl.value.path())
            expect(loc("#lab-notice")).to_contain_text("已载入草稿")
            pg.select_option("#lab-template", "通用 CEF")
            expect(loc("#lab-results")).to_contain_text("完整解析 1 / 1")
            pg.goto(base + "/parsers?edit=new")
            pg.fill("#lab-samples", "login from 192.0.2.2")
            pg.click("#lab-detect")
            pg.wait_for_selector("#lab-body")
            loc("#lab-body").evaluate("(e)=>e.setSelectionRange(0,5)")
            pg.click("#lab-add")
            pg.select_option("#lab-kind", "IP")
            pg.select_option("#lab-target", "src_ip")
            loc("#lab-body").evaluate("(e)=>e.setSelectionRange(11,20)")
            pg.click("#lab-add")
            pg.click("#lab-use")
            expect(loc("#lab-results")).to_contain_text("src_ip  192.0.2.2")
            log = "event=diagnostic;src=192.0.2.9;data=" + "演示" * 300 + "END"
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.sendto(log.encode(), ("127.0.0.1", udp))
            time.sleep(0.5)
            pg.goto(base + "/logs?kind=unidentified")
            pg.click("button[value=from_diagnostic]")
            expect(loc("#lab-samples")).to_have_value(log)
            pg.wait_for_selector(".lab-map select")
            verify_device_views(pg, base, output)
            verify_alert_notification_views(pg, base, output)
            print(
                "PASS desktop, mobile, scope, save, export, import, library, grok, diagnostic",
                errors,
            )
            assert not json.loads(path.read_text())["push_enabled"]
            assert not errors, errors
            b.close()
    finally:
        server.terminate()
        server.wait(timeout=12)
