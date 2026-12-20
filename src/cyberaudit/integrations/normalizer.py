from collections import defaultdict

from .models import Finding


def reconcile(rows: list[Finding]) -> tuple[Finding, ...]:
    """Compare unredacted records within one file only."""
    groups: dict[str, set[tuple[tuple[str, str], ...]]] = defaultdict(set)
    first: dict[tuple[tuple[str, str], ...], str] = {}
    for row in rows:
        groups[row.control].add(tuple(row.original.items()))
    output = []
    for row in rows:
        key = tuple(row.original.items())
        changes = {}
        if row.control.strip():
            if len(groups[row.control]) > 1:
                changes["review"] = " · ".join(
                    filter(None, ("Repeated ID / ID répété", row.review))
                )
            if key in first:
                changes["duplicate_of"] = first[key]
            else:
                first[key] = row.finding_id
        output.append(row.model_copy(update=changes))
    return tuple(output)
