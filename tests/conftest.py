import runpy
from pathlib import Path

import pytest


@pytest.fixture
def session(tmp_path, monkeypatch):
    folder = Path(__file__).resolve().parents[1] / "examples"
    monkeypatch.syspath_prepend(str(folder))
    digest = runpy.run_path(str(folder / "unified_sample.py"))["sample"](tmp_path)
    return (
        tmp_path / "scope.json",
        digest,
        tmp_path / "native.json",
        tmp_path / "audit.csv",
    )
