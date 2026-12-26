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
from pypdf import PdfReader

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
            audit_id = p.evaluate("a.id")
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
            nav(13)
            expected_refs = set(
                p.evaluate("state.catalog.assessment.controls.map(c=>c.ref)")
            )
            assert len(expected_refs) == 93
            refs_by_queue = {"ancs": {}, "iso": {}}
            for framework in ("ancs", "iso"):
                accessible = set()
                page_count = 0
                el("[name=qFramework]").select_option(framework)
                for queue in (
                    "manual",
                    "evidence",
                    "ready",
                    "conflict",
                    "reviewed",
                    "na",
                ):
                    queue_refs = set()
                    el("[name=qQueue]").select_option(queue)
                    el("[name=qGroup]").select_option("")
                    el("[name=qStatus]").select_option("")
                    fill("qSearch", "")
                    while (
                        p.locator('#questions [data-qpage="-1"]').count()
                        and not el('#questions [data-qpage="-1"]').is_disabled()
                    ):
                        p.locator('#questions [data-qpage="-1"]').click()
                    while True:
                        visible_refs = p.locator(".questionRow b").evaluate_all(
                            "els=>els.map(e=>e.textContent.trim().match(/^\\d+(?:\\.\\d+)?/)[0])"
                        )
                        accessible.update(visible_refs)
                        queue_refs.update(visible_refs)
                        next_page = p.locator('#questions [data-qpage="1"]')
                        if not next_page.count() or next_page.is_disabled():
                            break
                        next_page.click()
                        page_count += 1
                    refs_by_queue[framework][queue] = queue_refs
                assert accessible == expected_refs, (
                    framework,
                    sorted(expected_refs - accessible),
                )
                assert page_count > 0
            el("[name=qFramework]").select_option("ancs")
            el("[name=qQueue]").select_option("manual")
            el("[name=qGroup]").select_option("8")
            assert p.locator(".questionRow").count() == 10
            p.locator('#questions [data-qpage="1"]').click()
            assert p.locator(".questionRow").count() > 0
            p.locator('#questions [data-qpage="-1"]').click()
            el("[name=qQueue]").select_option("evidence")
            fill("qSearch", "8.22")
            click("#questions details.questionCategory summary")
            do("question:8.22")
            assert "Nmap" in el(".qObservations").inner_text()
            do("close")
            queue_87 = next(
                queue for queue, refs in refs_by_queue["ancs"].items() if "8.7" in refs
            )
            el("[name=qQueue]").select_option(queue_87)
            fill("qSearch", "8.7")
            click("#questions details.questionCategory summary")
            do("question:8.7")
            assert "4407" in el(".qObservations").inner_text()
            el("[name=status]").select_option("partial")
            el("[name=final]").check()
            submit()
            assert el("#msg").inner_text()
            fill(
                "justification",
                "Macro protection varies across applications."
                if lang == "en"
                else "La protection contre les macros varie selon les applications.",
            )
            submit()
            assert el("#msg").inner_text()
            el("[name=document]").set_input_files(
                dict(name="sample.txt", mimeType="text/plain", buffer=b"Demo")
            )
            el("[name=risk]").select_option(index=1)
            fill("notes", "LAB-WS-01")
            fill(
                "recommendation",
                "Apply the approved macro policy and retest Excel."
                if lang == "en"
                else "Appliquer la politique de macros et tester à nouveau Excel.",
            )
            assert not el("#msg").inner_text()
            el("dialog").evaluate("d=>d.scrollTop=0")
            shot("decision-" + lang)
            submit()
            assert p.evaluate("a.answers['ancs:8.7'].final")
            assert "1 / 93" in el("#answerProgress").inner_text()
            warning = "Check evidence" if lang == "en" else "Vérifier les preuves"
            linked = p.evaluate("""() => {
                const d = a.answers["ancs:8.7"];
                const key = d.evidence[0], original = a.integrity[key];
                try {
                    delete a.integrity[key];
                    filterQuestions();
                    return [riskAnswers(d.risk), $("#answerProgress").innerText,
                            $("#questions").textContent];
                } finally {
                    a.integrity[key] = original;
                    filterQuestions();
                }
            }""")
            assert (
                warning in linked[0] and "0 / 93" in linked[1] and warning in linked[2]
            ), linked
            assert "1 / 93" in el("#answerProgress").inner_text()
            fill("qSearch", "")
            el("[name=qQueue]").select_option("reviewed")
            el("[name=qStatus]").select_option("partial")
            assert p.locator(".questionRow").count() == 1
            el("[name=qFramework]").select_option("iso")
            assert not p.locator(".questionRow").count()
            el("[name=qStatus]").select_option("")
            queue_87_iso = next(
                queue for queue, refs in refs_by_queue["iso"].items() if "8.7" in refs
            )
            el("[name=qQueue]").select_option(queue_87_iso)
            fill("qSearch", "8.7")
            click("#questions details.questionCategory summary")
            do("question:8.7")
            el("[name=risk]").select_option(index=1)
            submit()
            assert p.evaluate("a.answers['ancs:8.7'].risk===a.answers['iso:8.7'].risk")
            el("[name=qFramework]").select_option("ancs")
            el("[name=qQueue]").select_option("reviewed")
            fill("qSearch", "4407")
            p.evaluate("scrollTo(0,0)")
            shot("questionnaire-" + lang)
            nav(4)
            assert p.locator("#controlList details").count() == 93
            do("framework:ISO2")
            for category, count in zip("5678", (37, 8, 14, 34), strict=True):
                el("#controlCategory").select_option(category)
                assert p.locator("#controlList details").count() == count
            el("#controlQuery").fill("win-firewall")
            assert p.locator("#controlList details").count() == 1
            click("#controlList summary")
            assert "p. 134" in el("#controlList").inner_text()
            assert ("Direct" if lang == "en" else "Directe") in el(
                "#controlList"
            ).inner_text()
            el("#controlQuery").fill("")
            click("#controlList summary")
            shot("iso27002-" + lang)
            do("framework:ISO")
            assert not p.locator("#controlList").count()
            do("framework:ANCS")
            el("#controlCategory").select_option("6")
            click("#controlList summary")
            shot("ancs-" + lang)
            assert p.locator("tbody tr:visible").count() == 10
            click('[data-step="1"]')
            assert p.locator("tbody tr:visible").count() == 6
            click('[data-step="-1"]')
            click("main tbody details summary")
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
            shot("report-files-" + lang)
            preview_button = p.locator('[data-do^="preview:"]').first
            while not preview_button.is_visible():
                next_file_page = p.locator(".pager [data-step='1']").last
                assert next_file_page.count() and not next_file_page.is_disabled()
                next_file_page.click()
            click('[data-do^="preview:"]:visible')
            assert len(el(".preview").inner_text()) > 200
            assert not p.locator(".preview script,.preview a,.preview button").count()
            submit()
            with p.expect_download() as result:
                click('[data-do^="download:"]:visible')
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
            do("open:" + audit_id)
            assert p.evaluate("a.id") == audit_id
            nav(13)
            el("[name=qQueue]").select_option("reviewed")
            fill("qSearch", "8.7")
            click("#questions details.questionCategory summary")
            do("question:8.7")
            assert el("[name=notes]").input_value() == "LAB-WS-01"
            assert el("[name=final]").is_checked()
            do("close")
            nav(0)
            assert p.evaluate("a.rows.length") == 18
            assert p.evaluate("a.info.simulated")
            nav(11)
            do("snapshot")
            preview = el("#modal").inner_text()
            gateway = "Default gateway" if lang == "en" else "Passerelle par défaut"
            assert gateway in preview and "192.0.2.1" in preview
            assert "Ethernet" in preview and "192.0.2.0/24" in preview
            assert p.evaluate("!a.local_ref")
            assert el("#modal [name=authorized]").evaluate(
                "field=>!field.validity.valid"
            )
            click("#modal [data-do=close]")
            assert p.evaluate("!a.local_ref")
            do("snapshot")
            el("#modal [name=authorized]").check()
            submit()
            assert p.evaluate("Object.keys(a.assets).length===1")
            assert p.evaluate("Object.values(a.assets)[0].history[0].mac") == (
                "02:00:00:00:01:14"
            )
            assert "02:00:00:00:01:14" in el("main").inner_text()
            assert "192.0.2.0/24" in el("main").inner_text()
            hosts = "".join(
                f'<host endtime="1780000000"><status state="up"/>'
                f'<address addr="192.0.2.{i}"/>'
                f'<address addrtype="mac" addr="02:00:00:00:02:{i}"/>'
                f'<hostnames><hostname name="{name}.example"/></hostnames></host>'
                for i, name in enumerate(["studio", "print", "archive", "finance"], 21)
            )
            el("#permitXML").check()
            el("[data-import=nmap]").set_input_files(
                dict(
                    name="training-lab.xml",
                    mimeType="application/xml",
                    buffer=f'<nmaprun scanner="nmap">{hosts}</nmaprun>'.encode(),
                )
            )
            p.wait_for_function("()=>Object.keys(a.assets).length===5")
            idle()
            if lang == "en":
                shot("network")
            nav(12)
            for i, (device, owner, level) in enumerate(
                [
                    ("Workstation", "Finance", "high"),
                    ("Laptop", "Design", "medium"),
                    ("Printer", "Operations", "low"),
                    ("Storage", "IT", "critical"),
                ]
            ):
                p.locator('[data-do^="annotate:"]').nth(i).click()
                fill("device", device)
                fill("owner", owner)
                el("[name=criticality]").select_option(level)
                submit()
            if lang == "fr":
                shot("inventory-fr")
            el("[name=sourceFilter]").select_option("nmap")
            assert p.locator("#assetRows tbody tr:visible").count() == 4
            el("[name=criticalityFilter]").select_option("low")
            assert p.locator("#assetRows tbody tr:visible").count() == 1
            el("main input[type=search]").fill("does-not-exist")
            assert not p.locator("#assetRows tbody tr:visible").count()
            for format_name in ("json", "csv"):
                with p.expect_download() as exported:
                    do("inventory_export:" + format_name)
                raw = exported.value.path().read_bytes()
                assert b"192.0.2." not in raw and b"critical" in raw
            nav(5)
            do("matrix")
            fill("high", "11")
            submit()
            assert p.evaluate("classify(10)==='medium'")
            do("scenario")
            french = lang == "fr"
            fill("title", "Indisponibilité du service" if french else "Service outage")
            click("#scenario summary")
            fill("life_context", "Finance")
            fill("life_information", "Factures" if french else "Invoices")
            fill("life_criteria", "Score < 10")
            fill("life_threat", "Panne" if french else "Equipment failure")
            fill("life_weakness", "Serveur unique" if french else "Single server")
            fill("life_controls", "Sauvegardes" if french else "Backups")
            fill(
                "life_consequences",
                "Retard de paiement" if french else "Payment delays",
            )
            fill("life_evaluation", "Seuil dépassé" if french else "Above threshold")
            network = (
                p.locator("[name=life_source] option").filter(has_text="nmap").first
            )
            el("[name=life_source]").select_option(network.get_attribute("value"))
            el("[name=life_criticality]").select_option("high")
            el("dialog").evaluate("d=>d.scrollTop=0")
            shot("risk-context-" + lang)
            click("#scenario summary")
            click("#estimates summary")
            for phase, rating in (
                ("initial", "5"),
                ("forecast", "3"),
                ("reassessed", "2"),
            ):
                el(f"[name=life_{phase}_l]").select_option(rating)
                el(f"[name=life_{phase}_i]").select_option("4")
                fill("life_" + phase + "_basis", "Simulation")
            fill("life_verifier", "QA")
            fill("life_verified_on", "2025-02-01")
            shot("risk-estimates-" + lang)
            click("#estimates summary")
            click("#treatment summary")
            fill("life_plan", "Tester la reprise" if french else "Test failover")
            el("[name=life_files]").check()
            el("[name=life_approval]").select_option("accepted")
            fill("life_approver", "Direction")
            fill("life_decided_on", "2025-02-02")
            fill("life_reason", "8 < 10")
            click("#treatment summary")
            click("#assist summary")
            for factor in (
                "exposure",
                "threat",
                "weakness",
                "sensitivity",
                "consequences",
                "controls",
            ):
                el("[name=factor_" + factor + "]").select_option(
                    "2" if factor == "controls" else "4"
                )
            do("useEstimate")
            assert el("[name=factor_decision]").input_value() == "apply"
            fill("factor_reason", "Simulation")
            shot("assisted-" + lang)
            click("#assist summary")
            click("#monitoring summary")
            fill("life_next_review", "2027-02-01")
            el("[name=likelihood]").select_option("4")
            el("[name=impact]").select_option("4")
            fill("rationale", "Simulation")
            fill("owner", "Finance")
            fill("target", "2027-01-20")
            el("[name=treatment]").select_option("mitigate")
            submit()
            assert not el("dialog").is_visible(), el("#msg").inner_text()
            assert p.evaluate(
                "a.risks.at(-1).score===16 && a.drafts[a.risks.at(-1).id].lifecycle.observation"
            )
            for destination in (5, 6, 7):
                nav(destination)
                el("#riskRows").locator("xpath=..").locator("input[type=search]").fill(
                    "service" if french else "outage"
                )
                el("#riskRows").evaluate("e=>e.scrollIntoView({block:'center'})")
                shot(f"risk-{destination}-{lang}")
            do("edit:" + p.evaluate("a.risks.at(-1).id"))
            assert el("[name=life_approval]").input_value() == "accepted"
            p.set_viewport_size(dict(width=390, height=960))
            click("#treatment summary")
            el("#treatment").evaluate("e=>e.scrollIntoView({block:'start'})")
            assert el("dialog").evaluate("d=>d.scrollWidth<=d.clientWidth")
            shot("risk-mobile-" + lang)
            p.set_viewport_size(dict(width=1536, height=1120))
            do("close")
            nav(14)
            assert p.locator(".csLine").count() == 106
            fill("query", "ID.AM-01")
            assert p.locator(".csLine").count() == 1
            do("outcome:ID.AM-01")
            fill("scope", "Finance")
            el("#modal [name=status]").select_option("partial")
            fill("current", "Postes recensés" if french else "Workstations listed")
            fill("target", "Inclure les serveurs" if french else "Include servers")
            el("[name=comparison]").select_option("gap")
            el("[name=priority]").select_option("high")
            click("#modal details summary")
            el('input[name^="link_asset/"]').check()
            submit()
            assert p.evaluate("a.profiles['ID.AM-01'].evidence.length") == 1
            do("cs:ID")
            shot("nist-" + lang)
            nav(9)
            assert p.evaluate(
                "a.info.simulated && a.info.organization==='Carthage Labs'"
            )
            el("[name=mode]").select_option("none")
            el("[name=iso27001]").check()
            fill(
                "objectives",
                "Examiner les contrôles et les risques du laboratoire"
                if french
                else "Review workstation controls and service continuity",
            )
            click("form[data-action=report] button.primary")
            dest = (screenshots or base) / ("demo-" + lang)
            dest.mkdir(parents=True, exist_ok=True)
            for name in [
                "dashboard.html",
                "audit-en.pdf",
                "audit-fr.pdf",
                "assessment.json",
                "register.csv",
                "nist.csv",
                "assets.csv",
                "assessments.csv",
                "technical.csv",
            ]:
                report_names = p.evaluate(
                    "()=>a.files.filter(f=>f.kind==='report').slice().reverse().map(f=>f.name)"
                )
                file_page = report_names.index(name) // 10
                pager = p.locator("main .scroll + .pager").last
                while int(pager.get_attribute("data-index") or "0") < file_page:
                    pager.locator('[data-step="1"]').click()
                while int(pager.get_attribute("data-index") or "0") > file_page:
                    pager.locator('[data-step="-1"]').click()
                file_id = p.evaluate(
                    "name=>a.files.findLast(f=>f.name===name).key", name
                )
                with p.expect_download() as download:
                    do("download:" + file_id)
                download.value.save_as(dest / name)
            french_report = " ".join(
                " ".join((page.extract_text() or "").split())
                for page in PdfReader(dest / "audit-fr.pdf").pages
            )
            assert "Exiger des règles interzones" in french_report
            assert "Require separate segmentation evidence" not in french_report
            assert "RÃ©ponse suggÃ©rée" not in french_report
            snapshot = json.loads((dest / "assessment.json").read_bytes())
            assert snapshot["simulated"] and snapshot["redaction"] == "none"
            assert len(snapshot["assessments"]) == 186 and len(snapshot["assets"]) == 5
            assert len(snapshot["nist"]) == 106
            assert any(x.get("suggested_score") == 16 for x in snapshot["register"])
            assert len(snapshot["technical"]) == 17
            assert sum(r["source"] == "nmap" for r in snapshot["observations"]) == 4
            assert len(snapshot["register"]) == len(
                {r["id"] for r in snapshot["register"]}
            )
            offline = browser.new_context(
                offline=True, viewport=dict(width=1400, height=1000)
            )
            report = offline.new_page()
            report.on("pageerror", lambda e: errors.append(str(e)))
            report.on(
                "request",
                lambda request: errors.append(request.url)
                if request.url.startswith("http")
                else None,
            )
            report.goto((dest / "dashboard.html").resolve().as_uri())
            assert report.locator("main:visible").get_attribute("lang") == lang
            report.screenshot(path=str(dest / "summary.png"))
            report.locator("main:visible select").select_option(lang + "-register")
            report.locator("main:visible input").fill("service" if french else "outage")
            assert report.locator("article:visible").count() >= 1
            report.locator("main:visible input").fill("")
            report.screenshot(path=str(dest / "matrix.png"))
            report.locator('button[data-cell="4-4"]:visible').click()
            assert report.locator("article:visible").count() == 1
            report.locator("main:visible .reset").click()
            report.locator("#switch").click()
            assert report.locator("main:visible").get_attribute("lang") != lang
            for code in ("en", "fr"):
                with report.expect_download() as pdf:
                    report.locator(f'a[download="audit-{code}.pdf"]').click()
                assert (
                    pdf.value.path().read_bytes()
                    == (dest / f"audit-{code}.pdf").read_bytes()
                )
            assert not errors, errors
            offline.close()
            nav(0)
            assert p.evaluate("a.rows.length") == 18
            p.set_viewport_size(dict(width=390, height=960))
            nav(14)
            shot("nist-mobile-" + lang)
            for i in range(14):
                nav(i)
            el("[name=qQueue]").select_option("manual")
            el("[name=qGroup]").select_option("")
            el("[name=qStatus]").select_option("")
            fill("qSearch", "")
            click("#questions details.questionCategory summary")
            group_refs = p.locator('input[name="groupRef"]')
            group_refs.nth(0).check()
            group_refs.nth(1).check()
            do("question:group")
            dialog = el("dialog")
            assert dialog.evaluate("d=>d.scrollHeight>d.clientHeight")
            shot("group-review-mobile-" + lang)
            el("[name=groupConfirm]").scroll_into_view_if_needed()
            assert dialog.evaluate("d=>d.scrollTop>0")
            assert el("[name=groupConfirm]").is_visible()
            do("close")
            queue_59 = next(
                queue for queue, refs in refs_by_queue["ancs"].items() if "5.9" in refs
            )
            el("[name=qQueue]").select_option(queue_59)
            fill("qSearch", "5.9")
            click("#questions details.questionCategory summary")
            do("question:5.9")
            assert "Design" in el(".qObservations").inner_text()
            assert el("dialog").evaluate("d=>d.scrollWidth<=d.clientWidth")
            do("close")
            p.evaluate("scrollTo(0,0)")
            shot("questionnaire-mobile-" + lang)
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


def check(screenshots: Path | None = None, exercise=exercise) -> None:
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
