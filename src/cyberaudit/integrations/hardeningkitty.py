import csv
import io
import re
from uuid import uuid4

from cyberaudit.evidence.integrity import Fingerprint
from cyberaudit.evidence.redaction import Policy

from .models import Assessment, Finding
from .normalizer import reconcile

CANDIDATES = {
    "win-firewall": ("firewall", "pare-feu"),
    "win-defender": ("antivirus", "real-time protection", "protection en temps réel"),
    "win-uac": ("user account control", "contrôle de compte", "uac"),
    "win-rdp": ("remote desktop", "bureau à distance", "rdp"),
    "win-smb1": ("smb1", "smbv1", "smb 1"),
    "win-bitlocker": ("bitlocker",),
    "win-updates": ("windows update",),
    "win-password-policy": ("password", "mot de passe"),
    "win-lockout-policy": ("account lockout", "verrouillage du compte"),
    "win-local-admins": ("local administrators", "administrateurs locaux"),
}


def assess_evidence(row: Finding, *, legacy_masked: bool = False) -> Finding:
    """Keep the source verdict intact while qualifying the basis for a decision."""
    if row.status not in {"pass", "fail"}:
        return row
    if (
        "result" in row.limitations
        or not row.observed.strip()
        or row.observed.strip().upper() == "-NODATA-"
    ):
        return row.model_copy(update={"status": "unknown", "priority": False})
    if row.default_used or legacy_masked:
        return row.model_copy(update={"status": "review", "priority": False})
    return row


def normalize(raw: dict[str, str], index: int, *, legacy: bool = False) -> Finding:
    r = {k.strip().casefold(): v for k, v in raw.items()}

    def get(key: str) -> str:
        return r.get(key, "")

    verdict = get("testresult")
    label = verdict.strip().casefold()
    if "testresult" not in r and get("severity").strip().lower() == "passed":
        label = "passed"
    status = {
        "passed": "pass",
        "failed": "fail",
        "error": "error",
        "n/a": "na",
        "not applicable": "na",
        "réussi": "pass",
        "échec": "fail",
        "erreur": "error",
        "non applicable": "na",
    }.get(label, "unknown")
    title = (get("category") + " " + get("name")).casefold()
    review = ", ".join(
        code for code, terms in CANDIDATES.items() if any(t in title for t in terms)
    )
    missing = tuple(
        k
        for k in ("id", "category", "name", "result", "recommended")
        if not get(k).strip()
    )
    severity = get("severityfinding") or get("severity")
    row = Finding.model_validate(
        dict(
            finding_id=f"hardeningkitty:{index}",
            record=index,
            provider="hardeningkitty",
            control=get("id"),
            category=get("category"),
            name=get("name"),
            status=status,
            original_status=verdict,
            default_used=not legacy
            and get("defaultvalue").strip().casefold() == "true",
            expected=get("recommended"),
            observed=get("result"),
            severity=severity,
            priority=status == "fail"
            and severity.strip().casefold()
            in {"high", "critical", "élevée", "élevé", "critique"},
            recommendation=get("recommendation"),
            collected=get("timestamp"),
            baseline=get("baseline") or get("listname"),
            original=raw,
            limitations=missing + (("status",) if status == "unknown" else ()),
            review=review,
        )
    )
    return row if legacy else assess_evidence(row)


def redact(row: Finding, policy: Policy) -> Finding:
    fields = (
        "control",
        "category",
        "name",
        "original_status",
        "expected",
        "observed",
        "severity",
        "recommendation",
        "collected",
        "baseline",
    )
    clean = {k: policy.clean(getattr(row, k)) for k in fields if getattr(row, k)}
    return row.model_copy(update={**clean, "original": {}})


class HardeningKitty:
    name = "hardeningkitty"
    version = "1.1"
    platforms: tuple[str, ...] = ("Windows",)
    formats: tuple[str, ...] = ("CSV",)
    max_bytes = 2_000_000
    source = "HardeningKitty Audit"
    limitations = "Offline only. Host, session and baseline cannot be inferred."

    def validate(self, audit: Assessment) -> None:
        """Verify normalized evidence and links before counting saved records."""
        if (
            audit.adapter_version not in ("1.0", self.version)
            or audit.provider != self.name
        ):
            raise ValueError("Unsupported adapter")
        previous: dict[str, Finding] = {}
        for row in audit.findings:
            if (
                row.provider != self.name
                or row.record < 1
                or row.finding_id != f"{self.name}:{row.record}"
                or row.finding_id in previous
            ):
                raise ValueError("Invalid identity")
            if audit.redaction != "none" and row.original:
                raise ValueError("Unexpected raw evidence")
            if audit.adapter_version == self.version and assess_evidence(row) != row:
                raise ValueError("Unsupported verdict for missing or inferred evidence")
            if row.duplicate_of:
                target = previous.get(row.duplicate_of)
                if (
                    not target
                    or target.duplicate_of
                    or row
                    != target.model_copy(
                        update={
                            "record": row.record,
                            "finding_id": row.finding_id,
                            "duplicate_of": row.duplicate_of,
                        }
                    )
                ):
                    raise ValueError("Invalid duplicate")
            previous[row.finding_id] = row
        if audit.redaction == "none":
            rebuilt = reconcile(
                [
                    normalize(
                        r.original, r.record, legacy=audit.adapter_version == "1.0"
                    )
                    for r in audit.findings
                ]
            )
            if rebuilt != audit.findings:
                raise ValueError("Inconsistent evidence")

    def for_report(self, audit: Assessment) -> Assessment:
        """Reassess legacy exports in memory without changing the original evidence."""
        self.validate(audit)
        if audit.adapter_version == self.version:
            return audit
        if audit.redaction == "none":
            rows = reconcile([normalize(r.original, r.record) for r in audit.findings])
        else:
            rows = tuple(assess_evidence(r, legacy_masked=True) for r in audit.findings)
        return audit.model_copy(update={"findings": rows})

    def parse(
        self, data: bytes, encoding: str, policy: Policy | None, simulated: bool
    ) -> Assessment:
        if encoding == "auto":
            encoding = (
                "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
            )
        if encoding not in ("utf-16", "utf-8-sig", "cp1252"):
            raise ValueError("Encoding")
        body = data.decode(encoding)
        if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", body):
            raise ValueError("Binary")
        header = body.partition("\n")[0]
        delimiter = ";" if header.count(";") > header.count(",") else ","
        reader = csv.reader(
            io.StringIO(body, newline=""), delimiter=delimiter, strict=True
        )
        rows = []
        try:
            keys = next(reader, [])
            names = {k.strip().casefold() for k in keys}
            if (
                len(names) != len(keys)
                or "" in names
                or len(keys) > 40
                or any(len(k) > 80 for k in keys)
                or not {"id", "name", "result"} <= names
                or not names.intersection({"severity", "testresult"})
            ):
                raise ValueError("Header")
            for i, values in enumerate(reader, 1):
                if not values:
                    continue
                if (
                    len(values) != len(keys)
                    or i > 5000
                    or any(len(v) > 8192 for v in values)
                    or not any(v.strip() for v in values)
                ):
                    raise ValueError("Record")
                rows.append(normalize(dict(zip(keys, values, strict=True)), i))
        except csv.Error as exc:
            raise ValueError("CSV") from exc
        findings = reconcile(rows)
        if policy:
            findings = tuple(redact(row, policy) for row in findings)
        return Assessment(
            schema_version="import-1",
            import_id=uuid4(),
            provider=self.name,
            adapter_version=self.version,
            source=Fingerprint.of(data),
            encoding=encoding,
            simulated=simulated,
            redaction=policy.mode if policy else "none",
            findings=findings,
        )
