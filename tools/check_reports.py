"""Optional browser smoke test for the simulated examples only. Requires Playwright and Chrome."""

import sys
from pathlib import Path

from playwright.sync_api import sync_playwright


def check(folder: Path, artifacts: Path) -> None:
    artifacts.mkdir(exist_ok=True, parents=True)
    with sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 1050}, offline=True)
        errors = []
        requests = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("request", lambda r: requests.append(r.url.split(":")[0]))
        page.set_default_timeout(5000)
        for initial in ("fr", "en"):
            page.goto((folder / f"sample-audit-{initial}.html").resolve().as_uri())
            root = page.locator(".sheet:visible")
            assert root.get_attribute("lang") == initial
            assert root.locator("tbody").count() == 10
            assert root.locator(".tag").inner_text().lower() in (
                "simulated data",
                "données simulées",
            )
            page.screenshot(path=artifacts / f"desktop-{initial}.png", full_page=True)
            if initial == "en":
                bottom = root.locator(".priority").evaluate(
                    "e=>Math.ceil(e.getBoundingClientRect().bottom)+16"
                )
                page.screenshot(
                    path=artifacts / "dashboard.png",
                    clip={"x": 0, "y": 0, "width": 1440, "height": bottom},
                )
            assert root.locator(".source").count() == 23
            assert (
                root.locator("a.source")
                .first.get_attribute("href")
                .endswith("#page=69")
            )
            assert root.locator(".jump").count() == 2
            for jump in root.locator(".jump").all():
                root.locator(".filter").select_option("PASS")
                jump.click()
                row = root.locator(
                    "tbody[data-id='" + jump.get_attribute("data-check") + "']"
                )
                assert row.locator(".detail").is_visible()
                assert page.evaluate("window.scrollY > 0")
                assert root.locator("header").bounding_box()["y"] == 0
                row.locator(".open").click()
            root.locator(".filter").select_option("FAIL")
            assert root.locator("tbody:visible").count() == 1
            root.locator(".open:visible").click()
            assert "10 characters" in root.locator(".detail:visible").inner_text()
            root.locator(".filter").select_option("")
            root.locator("input").fill("win-uac")
            assert root.locator("tbody:visible").count() == 1
            root.locator("input").fill("never-no-match")
            assert root.locator(".none").is_visible()
            root.locator("input").fill("")
            for key in ("status", "topic", "ref"):
                sort = root.locator(f"button[data-sort={key}]")
                sort.click()
                first = root.locator("tbody").first.get_attribute("data-" + key)
                sort.click()
                assert first != root.locator("tbody").first.get_attribute("data-" + key)
            for lang in (initial, "fr" if initial == "en" else "en"):
                if lang != initial:
                    root.locator(".language").select_option(lang)
                assert page.locator("html").get_attribute("lang") == lang
                assert root.locator("h1").inner_text() == (
                    "IT audit report"
                    if lang == "en"
                    else "Rapport d’audit informatique"
                )
                assert (
                    "Recommandations" if lang == "fr" else "Recommendations"
                ) in root.locator(".detail:visible").inner_text()
                with page.expect_download() as completed:
                    root.locator("a[download]").click()
                download = completed.value
                assert download.suggested_filename == f"audit-{lang}.pdf"
                assert (
                    download.path().read_bytes()
                    == (folder / f"sample-audit-{lang}.pdf").read_bytes()
                )
            page.evaluate("window.print=()=>window.printed=true")
            root.locator(".print").click()
            assert page.evaluate("window.printed")
            root.locator(".filter").select_option("FAIL")
            page.emulate_media(media="print")
            assert root.locator("header").is_hidden()
            assert root.locator(".detail:visible").count() == 10
            page.pdf(path=artifacts / f"print-{initial}.pdf", format="A4")
            page.emulate_media(media="screen")
            root.locator(".filter").select_option("")
            for width in [1440, 1024, 860, 768, 390, 320]:
                page.set_viewport_size({"width": width, "height": 900})
                assert page.evaluate(
                    "document.documentElement.scrollWidth<=innerWidth"
                ), width
                if width == 390:
                    page.screenshot(
                        path=artifacts / f"mobile-{initial}.png", full_page=True
                    )
            page.set_viewport_size({"width": 1440, "height": 1050})
        assert not errors, errors
        assert set(requests) <= {"file", "data", "blob"}, requests
        browser.close()
        print(
            "Offline Chrome: bilingual downloads, switching, filtering, search, sorting, details, print and six widths passed."
        )


if __name__ == "__main__":
    check(Path(sys.argv[1]), Path(sys.argv[2]))
