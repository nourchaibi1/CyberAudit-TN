"""End-to-end guide checks against a temporary workspace and simulated evidence."""

import sys
from pathlib import Path

from check_gui import check
from playwright.sync_api import sync_playwright


def exercise(base, pin, url, shots):
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="msedge", headless=True)
        for lang in ("en", "fr"):
            fr = lang == "fr"
            p = browser.new_page(viewport={"width": 1440, "height": 1030})
            errors = []
            p.on("pageerror", lambda e: errors.append(str(e)))
            p.on(
                "response",
                lambda r: errors.append(r.status)
                if r.status >= 400 and "favicon" not in r.url
                else None,
            )
            p.set_default_timeout(5000)
            p.goto(url)

            def idle():
                p.wait_for_selector("body:not(.busy)")
                assert not errors, errors

            def click(sel):
                p.locator(sel).first.click()
                idle()

            def do(action):
                click('[data-do="' + action + '"]')

            def field(name):
                return p.locator('[name="' + name + '"]').first

            def fill(name, value):
                field(name).fill(value)

            def opt(name, value):
                field(name).select_option(value)

            def submit():
                click("#modal button.primary")
                assert not p.locator("dialog").is_visible(), p.locator(
                    "#msg"
                ).inner_text()

            def shot(label):
                p.wait_for_selector("#notice", state="hidden", timeout=7000)
                assert p.evaluate("document.documentElement.scrollWidth<=innerWidth")
                p.screenshot(path=str(shots / f"guide-{label}-{lang}.png"))

            def step(n):
                do("guide:step:" + str(n))
                assert p.evaluate("a.guide.step") == n

            p.wait_for_selector("h1")
            if p.evaluate("fr") != fr:
                do("lang")
            start = p.locator('main [data-do="page:15"]').first
            assert start.inner_text().strip() == (
                "Lancer l’audit" if fr else "Start Audit"
            )
            start.click()
            idle()
            do("new")
            warnings = []

            def keep(dialog):
                warnings.append(dialog.message)
                dialog.dismiss()

            fill("organization", "Unsaved")
            p.once("dialog", keep)
            do("close")
            assert field("organization").input_value() == "Unsaved"
            p.once("dialog", keep)
            p.keyboard.press("Escape")
            assert p.locator("dialog").is_visible()
            assert p.evaluate(
                "!window.dispatchEvent(new Event('beforeunload',{cancelable:true}))"
            )
            for k, v in dict(
                organization="Carthage Labs",
                asset="LAB-WS-02",
                auditor="Demo",
                scope="Réseau de test" if fr else "Training network",
            ).items():
                fill(k, v)
            opt("simulated", "yes")
            field("authorized").check()
            submit()
            audit = p.evaluate("a.id")
            for k in ["ancs", "iso", "nist", "local", "confirmed"]:
                field(k).check()
            fill("controls", "5.9")
            p.once("dialog", keep)
            do("page:0")
            assert field("controls").input_value() == "5.9"
            assert (
                warnings
                == [
                    "Abandonner les modifications non enregistrées ?"
                    if fr
                    else "Discard unsaved changes?"
                ]
                * 3
            )
            fill("outcomes", "ID.AM-01")
            do("guide:exit")
            assert ("Reprendre l’audit" if fr else "Resume audit") in p.locator(
                f'[data-do="guide:open:{audit}"]'
            ).first.inner_text()
            do("guide:open:" + audit)
            assert field("controls").input_value() == "5.9"
            assert not field("confirmed").is_checked()
            field("confirmed").check()
            click("form[data-action=guideScope] button.primary")
            assert p.evaluate("state.guided.states[1]") == "pending"
            click('main [data-do="page:11"]')
            do("snapshot")
            field("authorized").check()
            submit()
            click('main [data-do="page:15"]')
            assert p.evaluate("state.guided.states[1]") == "done"
            click('.guideNav [data-do="guide:step:3"]')
            click('.guideNav [data-do="guide:step:2"]')
            step(3)
            do("guide:skip")
            fill("reason", "Simulation")
            submit()
            assert p.evaluate("state.guided.states[2]") == "skipped"
            do("guide:undo")
            do("guide:exit")
            p.reload()
            p.wait_for_selector("h1")
            do("guide:open:" + audit)
            assert p.evaluate("a.guide.step") == 3
            for fw in ("ancs", "iso"):
                do("guide:review:" + fw + ":5.9")
                assert field("evidence").is_checked()
                if fw == "iso":
                    assert (
                        field("status").input_value() == "partial"
                        and not field("final").is_checked()
                    )
                opt("status", "partial")
                fill(
                    "justification",
                    "Un poste observé" if fr else "One workstation observed",
                )
                field("final").check()
                submit()
            do("guide:review:nist:ID.AM-01")
            fill("scope", "Lab")
            opt("status", "partial")
            fill("current", "Un poste observé" if fr else "One workstation observed")
            assert p.locator('input[name^="link_asset/"]').first.is_checked()
            submit()
            assert p.evaluate("state.guided.states[2]") == "done"
            shot("controls")
            step(4)
            do("guide:reviewed")
            step(5)
            do("scenario")
            fill("title", "Indisponibilité" if fr else "Service outage")
            click("#scenario summary")
            for name, value in dict(
                context="LAN",
                information="ERP",
                threat="Panne" if fr else "Failure",
                controls="Sauvegarde" if fr else "Backup",
                weakness="Serveur unique" if fr else "Single server",
                consequences="Retard" if fr else "Delay",
                criteria="Score < 10",
                evaluation="16 > 10",
            ).items():
                fill("life_" + name, value)
            opt("life_criticality", "high")
            click("#scenario summary")
            click("#treatment summary")
            field("life_files").check()
            click("#treatment summary")
            click("#assist summary")
            for k in [
                "exposure",
                "weakness",
                "controls",
                "threat",
                "sensitivity",
                "consequences",
            ]:
                opt("factor_" + k, "2" if k == "controls" else "4")
            do("useEstimate")
            fill("factor_reason", "Simulation")
            fill("rationale", "Simulation")
            field("validate").check()
            submit()
            assert p.evaluate("state.guided.states[4]") == "done"
            step(6)
            shot("actions")
            click('[data-do^="guide:plan:"]')
            assert field("life_plan").input_value()
            opt("treatment", "mitigate")
            fill("owner", "Operations")
            fill("target", "2027-10-10")
            opt("life_approval", "approved")
            fill("life_approver", "Demo")
            fill("life_decided_on", "2025-12-12")
            fill("life_reason", "Simulation")
            click("#monitoring summary")
            fill("life_next_review", "2027-11-11")
            field("validate").check()
            submit()
            step(7)
            assert p.evaluate("state.guided.states.slice(0,6).every(x=>x==='done')"), (
                p.evaluate("state.guided.states")
            )
            click('main [data-do="page:9"]')
            click('form[data-action="report"] button.primary')
            click('main [data-do="page:15"]')
            assert p.evaluate("state.guided.complete")
            shot("summary")
            p.set_viewport_size({"width": 390, "height": 940})
            shot("mobile")
            for n in range(1, 8):
                step(n)
                assert p.evaluate("document.documentElement.scrollWidth<=innerWidth"), n
            do("guide:exit")
            assert p.evaluate("state.audits.find(x=>x.id===a.id).complete")
            print(
                lang,
                "seven steps, restart, scoring, approval and export passed",
                flush=True,
            )
            p.close()
        browser.close()


if __name__ == "__main__":
    check(Path(sys.argv[1]), exercise)
