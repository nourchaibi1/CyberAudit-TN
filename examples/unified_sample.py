"""Simulated session only. No host reads or assessment execution."""

import hashlib
import json
import sys
from pathlib import Path

from build_samples import sample_data

from cyberaudit.evidence.integrity import write_new
from cyberaudit.integrations.dependency import BASELINE

CSV = """ID,Category,Name,Severity,Result,Recommended,TestResult,SeverityFinding,DefaultValue,Filter
4407,Office,Excel macro policy,High,0,1,Failed,High,False,
4411,Office,PowerPoint macro policy,Passed,1,1,Passed,High,False,
4415,Office,Word macro policy,High,,1,Failed,High,True,
4300,Logging,Script block logging,Medium,0,1,Failed,Medium,True,
9001,Network,Firewall policy,Passed,1,1,Passed,Medium,False,
9001,Network,Firewall policy,Passed,1,1,Passed,Medium,False,
9002,Access,Example policy,High,0,1,Failed,High,False,
9002,Access,Example policy,Passed,1,1,Passed,High,False,
"""


def sample(folder: Path, csv_text: str = CSV) -> str:
    data = sample_data()
    native = json.dumps(data).encode()
    external = csv_text.encode()
    write_new(folder / "native.json", native)
    write_new(folder / "audit.csv", external)
    start = "2026-05-12T09:30:00Z"
    end = "2026-05-12T09:45:00Z"
    common = dict(
        asset="20000000-0000-4000-8000-000000000002",
        profile="30000000-0000-4000-8000-000000000003",
        session=data["session"]["id"],
        simulated=True,
        start=start,
        end=end,
    )
    spec = dict(
        authorized=True,
        start=start,
        end=end,
        native=dict(
            **common,
            version="0.6.0",
            scope="windows-device",
            sha256=hashlib.sha256(native).hexdigest(),
        ),
        hardeningkitty=dict(
            **common,
            version="0.9.4",
            scope="windows-user",
            mode="Audit",
            language_warning=True,
            baseline=BASELINE,
            records=len(csv_text.splitlines()) - 1,
            sha256=hashlib.sha256(external).hexdigest(),
        ),
    )
    body = json.dumps(spec, indent=2).encode()
    write_new(folder / "scope.json", body)
    return hashlib.sha256(body).hexdigest()


if __name__ == "__main__":
    print(sample(Path(sys.argv[1])))
