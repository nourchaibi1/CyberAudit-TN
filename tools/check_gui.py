"""Run with the browser extra and Edge. Only simulated audits use this temporary server."""

import json
import runpy
import secrets
import socket
import sys
import threading
import time
from pathlib import Path
from tempfile import TemporaryDirectory

import uvicorn
from playwright.sync_api import sync_playwright

from cyberaudit.gui.server import application


def exercise(base: Path, pin: str, url: str, screenshots: Path | None) -> None:
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="msedge", headless=True)
        p = browser.new_page(viewport=dict(width=1536, height=1120))
        p.on("dialog", lambda dialog: dialog.accept())
        p.add_init_script(
            "Object.defineProperty(navigator,'clipboard',{value:{writeText:async value=>window.copied=value}})"
        )
        errors = []
        p.on("pageerror", lambda e: errors.append(str(e)))
        p.on(
            "response",
            lambda r: errors.append(r.status)
            if r.status >= 400 and "favicon" not in r.url
            else None,
        )
        p.set_default_timeout(9000)
        p.goto(url)

        def el(s):
            return p.locator(s).first

        def idle():
            p.wait_for_selector("body:not(.busy)")
            assert not errors, errors

        def click(s):
            el(s).click()
            idle()

        def do(k):
            return click('[data-do="' + k + '"]')

        def fill(k, v):
            return el("[name=" + k + "]").fill(v)

        def submit():
            return click("#modal button.primary")

        def nav(i):
            if p.viewport_size["width"] < 980:
                do("menu")
            do("page:" + str(i))
            assert p.evaluate("page") == i and p.evaluate(
                "document.documentElement.scrollWidth<=innerWidth"
            )
            assert el("h1").inner_text() == p.evaluate("titles()[page]")

        def shot(name):
            if not screenshots:
                return
            p.wait_for_selector("#notice", state="hidden", timeout=7000)
            p.screenshot(path=str(screenshots / ("gui-" + name + ".png")))

        for lang in ("en", "fr"):
            el("h1").wait_for()
            if p.locator("html").get_attribute("lang") != lang:
                do("lang")
            assert p.locator("html").get_attribute("lang") == lang
            nav(1)
            do("new")
            for k, v in dict(
                organization="Carthage Labs",
                asset="LAB-WS-01",
                auditor="Demo",
                scope="Lab workstation",
            ).items():
                fill(k, v)
            el("[name=simulated]").select_option("yes")
            el("[name=authorized]").check()
            submit()
            assert p.evaluate("a.info.simulated")
            click('.steps [aria-current="step"]')
            assert p.evaluate("page") == 2
            nav(6)
            assert not p.locator(".matrix").count()
            for role, name in [
                ("native", "native.json"),
                ("csv", "audit.csv"),
                ("scope", "scope.json"),
            ]:
                nav(2 if role == "native" else 3)
                if role == "csv":
                    el("[data-role=csv]").evaluate(
                        """(element,text)=>{
                            const dt = new DataTransfer();
                            dt.items.add(new File([Uint8Array.from(text)],'audit.csv'));
                            element.dispatchEvent(new DragEvent('drop',{
                                dataTransfer:dt,bubbles:true,cancelable:true
                            }));
                        }""",
                        list((base / "demo" / name).read_bytes()),
                    )
                else:
                    el("[data-import=" + role + "]").set_input_files(
                        base / "demo" / name
                    )
                p.wait_for_function("()=>!!a." + role)
                idle()
            assert el("[data-do=combine]").is_disabled()
            fill("pin", pin)
            do("combine")
            assert p.evaluate("a.rows.length") == 18
            assert p.evaluate("state.catalog.rules.length") in (16, 31)
            nav(4)
            assert p.locator("tbody tr:visible").count() == 10
            click('[data-step="1"]')
            assert p.locator("tbody tr:visible").count() == 6
            click('[data-step="-1"]')
            click("main details summary")
            click('[data-do^="note:"]:visible')
            fill("note", "Demo")
            submit()
            nav(5)
            for key, d in json.loads((base / "demo/decisions.json").read_text())[
                "decisions"
            ].items():
                do("edit:" + key)
                for k in ("likelihood", "impact"):
                    el("[name=" + k + "]").select_option(str(d[k]))
                assert el("#score b").inner_text() == str(d["likelihood"] * d["impact"])
                fill("rationale", d["rationale"])
                if d["validation"] == "validated":
                    el("[name=validate]").check()
                submit()
            assert p.evaluate("a.risks.filter(r=>r.score).length") == 4
            nav(6)
            if lang == "fr":
                shot("risks-fr")
            do("cell:5-5")
            assert p.locator("#riskRows tbody tr:visible").count() == 1
            do("clear")
            nav(7)
            el("#severity").select_option("critical")
            assert p.locator("#riskRows tbody tr:visible").count() == 1
            el("#stage").select_option("closed")
            assert not p.locator("#riskRows tbody tr:visible").count()
            do("clear")
            click('[data-do^="edit:"]')
            el("[name=progress]").select_option("closed")
            assert el("[name=notes]").evaluate("field=>field.required")
            el("[name=progress]").select_option("in_progress")
            fill("owner", "IT")
            fill("notes", "Demo")
            submit()
            nav(8)
            click('[data-do^="copy:"]')
            assert p.evaluate("window.copied") == p.evaluate("a.files.at(-1).sha256")
            do("verify")
            do("manifest")
            nav(9)
            for mode in ["targeted", "none", "strict"]:
                el("[name=mode]").select_option(mode)
                assert el("[name=terms]").is_visible() == (mode == "targeted")
            click("form[data-action=report] button.primary")
            click('[data-do^="preview:"]')
            assert len(el(".preview").inner_text()) > 200
            assert not p.locator(".preview script,.preview a,.preview button").count()
            submit()
            with p.expect_download() as result:
                click('[data-do^="download:"]')
            assert result.value.path().stat().st_size > 0
            assert p.locator('[data-do^="download:"]').count() >= 5
            nav(10)
            assert p.locator("main").inner_text().find(str(base)) == -1
            do("backup")
            key = p.evaluate(
                "state.backups.sort((x,y)=>y.date.localeCompare(x.date))[0].key"
            )
            do("restore:" + key)
            fill("confirm", key)
            submit()
            nav(1)
            click('[data-do^="open:"]')
            nav(0)
            assert p.evaluate("a.rows.length") == 18
            assert p.evaluate("a.info.simulated")
            p.set_viewport_size(dict(width=390, height=960))
            for i in range(11):
                nav(i)
            nav(0)
            p.set_viewport_size(dict(width=1536, height=1120))
            print(lang, "desktop and mobile passed")
            if lang == "en" and screenshots:
                shot("overview")
                p.set_viewport_size(dict(width=390, height=960))
                assert p.evaluate("document.documentElement.scrollWidth<=innerWidth")
                shot("mobile")
                p.set_viewport_size(dict(width=1536, height=1120))
        browser.close()


def check(screenshots: Path | None = None) -> None:
    project = Path(__file__).resolve().parents[1]
    examples = project / "examples"
    sys.path.insert(0, str(examples))
    try:
        demo = runpy.run_path(str(examples / "risk_sample.py"))["demo"]
    finally:
        sys.path.pop(0)
    if screenshots:
        screenshots.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory() as folder, socket.socket() as sock:
        base = Path(folder)
        pin = demo(base / "demo")
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        token = secrets.token_urlsafe(32)
        app = application(base / "workspace", project, port, token)
        server = uvicorn.Server(
            uvicorn.Config(
                app,
                host="127.0.0.1",
                port=port,
                access_log=False,
                proxy_headers=False,
                log_level="warning",
            )
        )
        thread = threading.Thread(
            target=server.run, kwargs={"sockets": [sock]}, daemon=True
        )
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.05)
            assert server.started
            exercise(base, pin, f"http://127.0.0.1:{port}/#{token}", screenshots)
        finally:
            server.should_exit = True
            thread.join(timeout=10)


if __name__ == "__main__":
    check(Path(sys.argv[1]) if len(sys.argv) > 1 else None)
