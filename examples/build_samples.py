"""Generate only simulated portfolio reports, without reading local audit data."""

import json
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from cyberaudit.compliance import load_catalog, map_results, verify
from cyberaudit.reporting import html, pdf
from cyberaudit.reporting.models import snapshot


def sample_data() -> dict[str, object]:
    """Return fictional, non-identifying Windows observations."""
    rows = [
        (
            "defender",
            "PASS",
            "Real-time protection enabled",
            "Antivirus: enabled / Real-time protection: enabled",
        ),
        (
            "firewall",
            "PASS",
            "All three profiles enabled",
            "Domain: on / Private: on / Public: on",
        ),
        ("smb1", "PASS", "SMBv1 server disabled", "SMBv1 server: disabled"),
        (
            "uac",
            "NOT_ASSESSED",
            "Elevation prompts configured",
            "Policy value unavailable",
        ),
        (
            "password-policy",
            "FAIL",
            "Minimum length: 12 characters",
            "Minimum length: 10 characters",
        ),
        (
            "lockout-policy",
            "PARTIAL",
            "Threshold: 1–10 attempts / duration: at least 15 minutes",
            "Threshold: 5 attempts / duration: 10 minutes",
        ),
        (
            "local-admins",
            "MANUAL_REVIEW",
            "Membership approved by owner",
            "2 local entries / approval records not included",
        ),
        (
            "bitlocker",
            "INSUFFICIENT_PERMISSIONS",
            "System drive protection enabled",
            "Read request denied",
        ),
        (
            "updates",
            "MANUAL_REVIEW",
            "Approved automatic update schedule",
            "Local policy not set / central schedule unknown",
        ),
        ("rdp", "PASS", "Remote Desktop disabled", "Remote Desktop: disabled"),
    ]
    stamp = "2026-05-12T09:30:00Z"
    return dict(
        scope="runtime_and_native",
        session=dict(
            id="10000000-0000-4000-8000-000000000001",
            started_at=stamp,
            simulated=True,
            environment=dict(
                system="Windows", release="11", architecture="x64", python="3.13"
            ),
        ),
        runtime=[
            dict(check_id=k, status="PASS") for k in ("platform", "python-version")
        ],
        native=[
            dict(
                check_id="win-" + key,
                status=s,
                expected=e,
                observed=o,
                collected_at=stamp,
            )
            for key, s, e, o in rows
        ],
        summary=dict(Counter(s for _, s, _, _ in rows)),
    )


def build(out: Path) -> None:
    """Bundle both PDF translations into each standalone HTML example."""
    kb = load_catalog()
    data = sample_data()
    mapped = map_results(data, kb, verify(kb, None))
    with TemporaryDirectory() as folder:
        native = Path(folder) / "sim.json"
        path = Path(folder) / "review.json"
        native.write_text(json.dumps(data), encoding="utf-8")
        path.write_text(mapped.model_dump_json(), encoding="utf-8")
        r = snapshot(path, native)
    out.mkdir(exist_ok=True, parents=True)
    pdfs = {lang: pdf.render(r, lang) for lang in ("en", "fr")}
    for lang, content in pdfs.items():
        for fmt, body in [("pdf", content), ("html", html.render(r, lang, pdfs))]:
            with (out / f"sample-audit-{lang}.{fmt}").open("xb") as f:
                f.write(body)


if __name__ == "__main__":
    build(Path(__file__).parent)
