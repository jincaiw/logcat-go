"""Native binary + Chrome, private temporary state, no external traffic or push."""
from collections import Counter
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
from playwright.sync_api import expect, sync_playwright


def port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_until(check):
    for _ in range(250):
        if check():
            return
        time.sleep(0.1)
    raise AssertionError("timed out waiting for archive")


def captures(name):
    path = pathlib.Path(os.environ["LOGCAT_QA_LOGS"], name + "-log.zip")
    with zipfile.ZipFile(path) as z:
        for file in z.infolist():
            if file.filename.endswith(".txt"):
                with z.open(file) as stream:
                    for line in stream:
                        if line.strip():
                            yield line.rstrip(b"\r\n")


def send_tcp(records):
    with socket.create_connection(("127.0.0.1", tcp), timeout=30) as sock:
        for body in records:
            sock.sendall(str(len(body)).encode() + b" " + body)


with tempfile.TemporaryDirectory() as tmp:
    state = pathlib.Path(tmp)
    shots = pathlib.Path(os.getenv("LOGCAT_QA_SHOTS", tmp))
    shots.mkdir(parents=True, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("LOGCAT_")}
    cmd = [sys.argv[1], "-state-dir", tmp]
    pw = re.search(r"初始/重置密码: (\S+)", subprocess.check_output(
        cmd + ["-init"], text=True, env=env))[1]
    config = state / "config.json"
    web, tcp, udp = port(), port(), port(socket.SOCK_DGRAM)
    while tcp == web:
        tcp = port()
    cfg = json.loads(config.read_text())
    cfg.update(web_addr=f"127.0.0.1:{web}", tcp_enabled=True, tcp_port=tcp,
               udp_ip="127.0.0.1", udp_port=udp, push_enabled=False,
               sendwbg_url="http://127.0.0.1:1/disabled", notes_ids=["isolated"],
               url_redirect="http://127.0.0.1:1", log_max_bytes=1048576)
    config.write_text(json.dumps(cfg))
    base = "http://" + cfg["web_addr"]
    root = state / "logs"
    url = base + "/logs?kind=raw"
    server = None

    def start():
        global server
        server = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
        for _ in range(100):
            assert server.poll() is None
            try:
                with urllib.request.urlopen(base + "/login", timeout=1):
                    return
            except OSError:
                time.sleep(0.05)
        raise AssertionError("startup failed")

    def login():
        pg.goto(base + "/login")
        pg.fill("[name=username]", "admin")
        pg.fill("[name=password]", pw)
        pg.get_by_role("button", name="登录").click()
        pg.goto(url)
        assert "日志查看" in pg.title()

    def count():
        return sum(f.stat().st_size // 96 for f in (root / "index").glob("*.idx*"))

    def view(mode):
        pg.select_option("#log-filter [name=view]", mode)
        pg.click("#log-filter button[type=submit]")

    try:
        start()
        example = '  {"event_name":"访问异常","src_ip":"192.0.2.10","severity_rank":3}  '
        binary = b"\xff\x00raw\nnext\r\n"
        demo = [example.encode()] + [
            f'<13>Dec 18 13:00:{i%60:02} firewall event=demo_{i} action=block'.encode()
            for i in range(53)
        ] + [binary]
        send_tcp(demo)
        wait_until(lambda: count() == len(demo))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(b"<13>udp-event", ("127.0.0.1", udp))
        wait_until(lambda: count() == len(demo) + 1)
        file = next((root / "raw").glob("*.log")).name
        (root / file).write_text("legacy content\n")
        with sync_playwright() as driver:
            b = driver.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH"))
            context = b.new_context(permissions=["clipboard-read", "clipboard-write"])
            context.route("**/*", lambda r: r.continue_()
                          if r.request.url.startswith(base + "/") else r.abort())
            pg = context.new_page()
            pg.set_default_timeout(6000)
            errors = []
            pg.on("pageerror", lambda e: errors.append(str(e)))
            pg.on("console", lambda m: errors.append(m.text)
                  if m.type in ("error", "warning") else None)
            login()
            rows = pg.locator(".archive-row")
            row = rows.first
            expect(rows).to_have_count(56)
            expect(rows.last).to_contain_text("UDP")
            for w, h in [(1135, 892), (390, 844)]:
                pg.set_viewport_size({"width": w, "height": h})
                pg.goto(url)
                expect(pg.locator("main h1")).to_have_text("日志查看")
                assert not pg.locator("vite-error-overlay,nextjs-portal").count()
                row.locator(".archive-payload summary").click()
                row.locator(".archive-actions summary").click()
                assert pg.evaluate("document.documentElement.scrollWidth<=innerWidth+1")
                pg.evaluate("window.scrollTo(0, 0)")
                pg.screenshot(path=shots / f"archive-{w}.png")
                row.get_by_text("复制原文", exact=True).click()
                expect(row).to_contain_text("原文已复制")
                assert pg.evaluate("navigator.clipboard.readText()") == example
                row.get_by_text("样本测试", exact=True).click()
                expect(pg.locator("#sample-test [name=source]")).to_have_value("127.0.0.1")
                assert pg.input_value("textarea.sample") == example
                pg.goto(url)
                row.locator(".archive-actions summary").click()
                row.get_by_text("创建解析器", exact=True).click()
                expect(pg.locator("#lab-samples")).to_have_value(example)
                expect(pg.locator("#lab-ip")).to_have_value("127.0.0.1")
                pg.goto(url)
                row.locator(".archive-actions summary").click()
                row.get_by_text("登记设备", exact=True).click()
                expect(pg.locator("#entity-editor [name=ip]")).to_have_value("127.0.0.1")
            pg.goto(url)
            with pg.expect_download() as dl:
                rows.nth(54).get_by_text("下载原文", exact=True).click()
            assert dl.value.path().read_bytes() == binary
            assert not rows.nth(54).locator('[formaction="/rules"]').count()
            view("original")
            expect(pg.locator(".log-raw")).to_contain_text("访问异常")
            assert "127.0.0.1:" not in pg.locator(".log-raw").inner_text()
            view("received")
            expect(pg.locator(".log-raw")).to_contain_text("127.0.0.1:")
            pg.select_option("#log-filter [name=size]", "50")
            view("list")
            expect(rows).to_have_count(50)
            pg.get_by_text("更早一页", exact=True).click()
            expect(rows).to_have_count(6)
            pg.get_by_text("更新一页", exact=True).click()
            expect(rows).to_have_count(50)
            pg.fill("#log-filter [name=source]", "192.0.2.99")
            view("list")
            expect(rows).to_have_count(0)
            pg.fill("#log-filter [name=source]", "127.0.0.1")
            view("list")
            expect(rows).to_have_count(50)
            pg.select_option("#log-filter [name=file]", "旧版-" + file)
            view("list")
            expect(pg.locator(".log-raw")).to_contain_text("legacy content")
            pg.goto(base + "/config")
            pg.get_by_text("报文存储状态", exact=True).click()
            expect(pg.locator("#settings")).to_contain_text("原文写入 56 条")
            pg.select_option("[name=store_original]", "false")
            pg.select_option("[name=store_received]", "false")
            pg.locator("#settings button").get_by_text("保存", exact=True).click()
            expect(pg.locator("main .error")).to_contain_text("至少保存一份")
            print("PASS desktop/mobile list, copy, modes, actions, binary, paging, legacy, config")
            server.terminate()
            server.wait(timeout=30)
            start()
            wait_until(lambda: (root / "raw" / (file + ".gz")).exists())
            login()
            expect(rows).to_have_count(56)
            row.locator(".archive-actions summary").click()
            with pg.expect_download() as dl:
                row.get_by_text("下载原文", exact=True).click()
            assert dl.value.path().read_bytes() == example.encode()
            print("PASS archived block access and exact download after restart")
            if os.getenv("LOGCAT_QA_LOGS"):
                total = count()
                for name, n in [("ips", 151), ("SkyEye", 30155), ("waf", 7628)]:
                    send_tcp(captures(name))
                    total += n
                    wait_until(lambda: count() == total)
                    pg.goto(url)
                    expect(rows.first).to_be_visible()
                    assert pg.evaluate("document.documentElement.scrollWidth<=innerWidth+1")
                    print("PASS TCP ingestion", name, n, "archive rows", total)
            assert not errors, errors
            assert not json.loads(config.read_text())["push_enabled"]
            server.terminate()
            server.wait(timeout=30)
            skipped = Counter()
            for path in (root / "delivery").glob("*.log*"):
                for line in path.read_bytes().splitlines():
                    record = json.loads(line)
                    assert record["Attempts"] == 0
                    skipped[record["Status"]] += 1
            assert not (skipped.keys() - {"推送未启用", "关键词过滤", "重复抑制", "渠道已停用"})
            assert not list((root / "journal").glob("*.wal"))
            print("PASS no delivery attempts after shutdown", dict(skipped))
            b.close()
    finally:
        if server is not None and server.poll() is None:
            server.terminate()
            server.wait(timeout=30)
