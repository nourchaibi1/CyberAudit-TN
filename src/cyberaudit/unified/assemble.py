"""One trusted scope, one native export and one original Audit CSV."""

from collections import defaultdict
from datetime import datetime
from pathlib import Path

from cyberaudit.checks import REGISTRY
from cyberaudit.compliance import NativeReport, load_catalog, map_results
from cyberaudit.evidence.integrity import Fingerprint, Kind, json_source
from cyberaudit.evidence.redaction import MASK, Policy
from cyberaudit.integrations.models import Finding
from cyberaudit.integrations.registry import ingest_file
from cyberaudit.models import Status

from .models import Dataset, Observation, Scope

Records = list[tuple[Path, Kind, Fingerprint]]
OUTCOMES = {
    "pass": Status.PASS,
    "fail": Status.FAIL,
    "review": Status.MANUAL_REVIEW,
    "unknown": Status.NOT_ASSESSED,
    "error": Status.ERROR,
    "na": Status.NOT_APPLICABLE,
}
DOMAINS = (
    dict.fromkeys(("win-firewall", "win-smb1", "win-rdp"), "network")
    | dict.fromkeys(
        ("win-uac", "win-local-admins", "win-password-policy", "win-lockout-policy"),
        "identity",
    )
    | {"win-defender": "endpoint", "win-bitlocker": "data", "win-updates": "updates"}
)


def conflicts(rows: tuple[Finding, ...]) -> dict[str, str]:
    """Require the same control definition, filter and target within one baseline."""
    groups: dict[tuple[str, ...], list[Finding]] = defaultdict(list)
    for row in rows:
        if not all(
            v.strip() for v in (row.control, row.name, row.expected)
        ) or row.status not in ("pass", "fail"):
            continue
        raw = {k.strip().lower(): v for k, v in row.original.items()}
        groups[
            (row.control, row.category, row.name, row.expected, raw.get("filter", ""))
        ].append(row)
    return {
        r.finding_id: g[0].finding_id
        for g in groups.values()
        if len({x.status for x in g}) > 1
        for r in g
    }


def assemble(
    scope: Path, trusted: str, native: Path, csv: Path
) -> tuple[Dataset, Records]:
    raw, sfp = json_source(scope)
    if sfp.sha256 != trusted:
        raise ValueError("Trusted scope digest mismatch")
    spec = Scope.model_validate(raw)
    a, b = spec.native, spec.hardeningkitty
    data, nfp = json_source(native)
    if nfp.sha256 != a.sha256:
        raise ValueError("Native digest mismatch")
    map_results(data, load_catalog(), {})
    audit = NativeReport.model_validate(data)
    if (
        not audit.native
        or a.session != audit.session.id
        or a.simulated != audit.session.simulated
        or audit.session.started_at != a.start
        or any(not a.start <= r.collected_at <= a.end for r in audit.native)
    ):
        raise ValueError("Incompatible native session")
    imported = ingest_file(
        "hardeningkitty", csv, encoding=b.encoding, simulated=b.simulated
    )
    if imported.source.sha256 != b.sha256 or len(imported.findings) != b.records:
        raise ValueError("CSV digest or record count mismatch")
    # A derivative with unvalidated asset/session metadata could contradict the
    # attestation. Accept only known report columns in the combined workflow.
    columns = {k.strip().casefold() for k in imported.findings[0].original}
    if not {
        "id",
        "name",
        "result",
        "testresult",
        "defaultvalue",
    } <= columns or columns - {
        "id",
        "category",
        "name",
        "severity",
        "result",
        "recommended",
        "testresult",
        "severityfinding",
        "defaultvalue",
        "filter",
        "timestamp",
        "baseline",
        "listname",
        "recommendation",
    }:
        raise ValueError("Unsupported unified CSV columns")
    session = str(a.session)
    asset, profile = str(a.asset), str(a.profile)
    rows = []
    ids = {r.check_id for r in audit.native}
    for check in audit.native:
        code = check.check_id
        rows.append(
            Observation(
                uid=f"{session}:native:{code}",
                provider="native",
                version=a.version,
                control=code,
                asset=asset,
                profile=profile,
                session=session,
                scope=a.scope,
                collected=check.collected_at,
                time_basis="observation",
                domain=DOMAINS[code],
                name=REGISTRY[code].title,
                verdict=check.status.value,
                normalized=check.status.value,
                status=check.status,
                expected=check.expected,
                observed=check.observed,
                source=a.sha256,
                priority=check.status in (Status.FAIL, Status.PARTIAL),
            )
        )
    disputes = conflicts(imported.findings)
    for row in imported.findings:
        when = datetime.fromisoformat(row.collected) if row.collected else b.end
        if when.tzinfo is None or not b.start <= when <= b.end:
            raise ValueError("Invalid row time")
        if any(
            v and v != b.baseline
            for k, v in row.original.items()
            if k.strip().casefold() in ("baseline", "listname")
        ):
            raise ValueError("Conflicting or unverifiable CSV baseline")
        if any(
            v.strip().casefold() not in ("true", "false")
            for k, v in row.original.items()
            if k.strip().casefold() == "defaultvalue"
        ):
            raise ValueError("Missing default indicator")
        group = disputes.get(row.finding_id, "")
        overlap = ", ".join(sorted(ids.intersection(row.review.split(", "))))
        if "Repeated ID" in row.review and not group:
            overlap = row.review
        status = Status.MANUAL_REVIEW if group else OUTCOMES[row.status]
        rows.append(
            Observation(
                uid=f"{session}:{row.finding_id}",
                provider="hardeningkitty",
                version=b.version,
                control=row.control,
                asset=asset,
                profile=profile,
                session=session,
                scope=b.scope,
                collected=when,
                time_basis="observation" if row.collected else "collection-end",
                domain=row.category,
                name=row.name,
                verdict=row.original_status,
                severity=row.severity,
                normalized=row.status,
                status=status,
                expected=row.expected,
                observed=row.observed,
                source=b.sha256,
                recommendation=row.recommendation,
                limitations=row.limitations
                + (("default",) if row.default_used else ()),
                duplicate_of=f"{session}:{row.duplicate_of}"
                if row.duplicate_of
                else "",
                conflict=f"{session}:{group}" if group else "",
                overlap=overlap,
                priority=row.priority and not group,
            )
        )
    bundle = Dataset(
        session=session,
        asset=asset,
        profile=profile,
        start=spec.start,
        end=spec.end,
        simulated=a.simulated,
        baseline=b.baseline,
        language_warning=b.language_warning,
        adapter=imported.adapter_version,
        redaction="none",
        fingerprints={
            "scope": sfp.sha256,
            "native": a.sha256,
            "hardeningkitty": b.sha256,
        },
        rows=tuple(rows),
    )
    return bundle, [
        (scope, "scope", sfp),
        (native, "audit", nfp),
        (csv, "csv", imported.source),
    ]


def sanitize(bundle: Dataset, policy: Policy) -> Dataset:
    def clean(r: Observation) -> Observation:
        fields = ["expected", "observed", "recommendation"]
        if r.provider == "hardeningkitty":
            fields.extend(["verdict", "control", "name", "domain", "severity"])
        values = {k: policy.clean(getattr(r, k)) for k in fields if getattr(r, k)}
        links = tuple(
            link.model_copy(
                update={
                    "summary": tuple(policy.clean(x) for x in link.summary)
                    if link.summary
                    else None,
                    "french": tuple(policy.clean(x) for x in link.french)
                    if link.french
                    else None,
                    **{
                        k: policy.clean(getattr(link, k))
                        for k in ("rationale", "limits", "applicability")
                    },
                }
            )
            if link.framework == "ISO"
            else link
            for link in r.links
        )
        limits = r.limitations
        if (
            r.status in (Status.FAIL, Status.PARTIAL)
            and r.missing_observation
            and "missing observation" not in limits
        ):
            limits = (*limits, "missing observation")
        return r.model_copy(
            update={
                **values,
                "asset": MASK,
                "profile": MASK,
                "links": links,
                "limitations": limits,
            }
        )

    return bundle.model_copy(
        update={
            "rows": tuple(clean(r) for r in bundle.rows),
            "asset": MASK,
            "profile": MASK,
            "redaction": policy.mode,
        }
    )
