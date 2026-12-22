"""Drafts stay separate from published rules and private source material."""

from collections import Counter
from hashlib import sha256
from pathlib import Path

import pytest

from cyberaudit.gui.assessment import available, catalog
from cyberaudit.unified.frameworks import inventory


def test_catalog():
    data = catalog()
    rows = data["controls"]
    assert [c["ref"] for c in rows] == [
        f"{n}.{i}"
        for n, size in enumerate((37, 8, 14, 34), 5)
        for i in range(1, size + 1)
    ]
    assert set(data["categories"]) == set("5678")
    for c in rows:
        assert 6 <= c["ancs"] <= 102 and 22 <= c["iso"] <= 155
        assert c["manual"] and len(c["summary"]) == 2
        assert ("unavailable" in c["evidence"]) == (not c["links"])
        for link in c["links"]:
            assert link["status"] == "draft"
            assert link["relevance"] in ("supporting", "direct")
            assert all(link["reason"]) and all(link["limit"])
    assert [(c["ancs"], c["iso"]) for c in rows if c["ref"] == "8.20"] == [(86, 134)]


def test_preserve_rules():
    rules, _ = inventory(None)
    links = [link for c in catalog()["controls"] for link in c["links"]]
    assert len(set((x["ref"], x["source"]) for x in links)) == len(links) == 38
    assert {
        (link["legacy"], link["ref"], link["source"], link["relevance"])
        for link in links
        if link["legacy"]
    } == {(r.link.id, r.link.ref, r.control, r.link.relevance) for r in rules}
    assert len(rules) == 16
    assert set(x["source"] for x in links) == {r.control for r in rules} | {
        "local",
        "nmap",
        "owner",
        "criticality",
    }


def test_private_project_if_present():
    root = Path("docs/sources")
    for name, path in [
        ("ancs", "ancs/ANCS_Referentiel_Audit_v3.1.pdf"),
        ("iso", "iso/ISO_IEC_27002_2022*.pdf"),
    ]:
        for source in root.glob(path):
            assert sha256(source.read_bytes()).hexdigest() == catalog()["sources"][name]
    if (root / "iso/catalog.json").exists():
        rules, _ = inventory(root)
        assert Counter(r.link.framework for r in rules) == {"ANCS": 16, "ISO": 15}


@pytest.mark.parametrize(
    "status,eligible",
    [("PASS", True), ("FAIL", True), ("ERROR", False), ("NOT_ASSESSED", False)],
)
def test_available(status, eligible):
    row = dict(status=status, control="4300", links=[])
    state = dict(rows=[row])
    assert not available(state)
    row["links"].append(dict(framework="ANCS"))
    assert available(state) == (["4300"] if eligible else [])


def test_inventory_integrity():
    asset = dict(
        history=[dict(source="nmap", ref="xml")], owner=" ", criticality="unknown"
    )
    state = dict(rows=[], assets={"test": asset}, integrity={"xml": "ok"})
    assert available(state) == ["nmap"]
    asset.update(owner="Team", criticality="high")
    assert available(state) == ["criticality", "nmap", "owner"]
    state["integrity"]["xml"] = "modified"
    assert not available(state)
