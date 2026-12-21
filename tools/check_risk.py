"""Offline Playwright checks against a generated risk assess folder."""

import json
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright


def check(folder: Path, preview: Path | None) -> None:
    register = json.loads((folder / "register.json").read_bytes())
    if preview and not register["simulated"]:
        raise ValueError("Use simulated data for previews")
    rows = register["register"]
    with sync_playwright() as engine:
        browser = engine.chromium.launch(channel="msedge", headless=True)
        page = browser.new_page(offline=True, viewport={"width": 1360, "height": 960})
        page.set_default_timeout(5000)
        errors = []
        page.on("pageerror", lambda err: errors.append(str(err)))
        page.goto((folder / "audit.html").resolve().as_uri())
        for lang in ["en", "fr"]:
            page.click(f"nav button[lang={lang}]")
            p = page.locator(f"main[lang={lang}]")
            panel = p.locator(".risk")
            if preview and lang == "en":
                panel.screenshot(path=preview)
            visible = panel.locator(".ritem:visible")
            assert visible.count() == len(rows)
            assert panel.locator("[data-cell]").count() == 25
            for y in range(1, 6):
                for x in range(1, 6):
                    button = panel.locator(f'[data-cell="{y}-{x}"]')
                    expected = [
                        r for r in rows if r["likelihood"] == y and r["impact"] == x
                    ]
                    assert int(button.inner_text()) == len(expected)
                    if expected or x == y == 1:
                        button.click()
                        assert visible.count() == len(expected)
                        assert all(r["id"] in panel.inner_text() for r in expected)
            for key in ["low", "medium", "high", "critical", "unscored"]:
                panel.locator("select").select_option(key)
                assert visible.count() == sum(r["severity"] == key for r in rows)
            for state in ["awaiting", "evidence", "validated", "provisional"]:
                panel.locator(f"[data-validation={state}]").click()
                assert visible.count() == sum(r["validation"] == state for r in rows)
            panel.locator(".rclear").click()
            if rows:
                panel.locator("input").fill(rows[0]["id"])
                assert visible.count() == 1
                visible.locator(".rhead").click()
                assert visible.locator("dl").is_visible()
                panel.locator(".rclear").click()
                panel.locator(".rsort").click()
                values = [
                    int(n)
                    for n in visible.evaluate_all(
                        "nodes=>nodes.map(e=>e.dataset.rank).filter(n=>n!='0')"
                    )
                ]
                assert values == sorted(values)
            count = p.locator("details").count()
            for key in ["status", "domain", "framework"]:
                p.locator(f"[data-chart={key}]").first.click()
                assert p.locator("details:visible").count() <= count
                p.locator(".reset").click()
            p.locator(".rows").locator("..").locator("input").fill("win-defender")
            assert p.locator("details:visible").count() == 1
            p.locator(".reset").click()
            assert p.locator("details:visible").count() == count
            p.locator("[data-sort=status]").click()
            if p.locator(".jump").count():
                p.locator(".jump").first.click()
                assert p.locator("details[open]").count() == 1
            with page.expect_download() as download:
                page.locator(f'a[download="{lang}.pdf"]').click()
            assert (
                download.value.path().read_bytes()
                == (folder / f"{lang}.pdf").read_bytes()
            )
            page.set_viewport_size({"width": 390, "height": 840})
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            page.set_viewport_size({"width": 1360, "height": 960})
            print(
                lang, count, "observations, risk and technical controls OK", flush=True
            )
        assert not errors
        browser.close()


if __name__ == "__main__":
    check(Path(sys.argv[1]), Path(sys.argv[2]) if len(sys.argv) > 2 else None)
