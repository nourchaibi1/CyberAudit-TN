"""Check interface, result model and registry."""

import json
from abc import ABC, abstractmethod
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, ClassVar, TypeVar

from pydantic import AwareDatetime, Field

from cyberaudit.core.executor import Result
from cyberaudit.core.platform import detect
from cyberaudit.core.windows import Probe, run_probe
from cyberaudit.models import Record, Status

Runner = Callable[[Probe], Result]

_FAILURES = {
    "MISSING": Status.NOT_ASSESSED,
    "TIMEOUT": Status.ERROR,
    "INSUFFICIENT_PERMISSIONS": Status.INSUFFICIENT_PERMISSIONS,
    "ERROR": Status.ERROR,
}
_CATEGORIES = {
    "PermissionDenied": Status.INSUFFICIENT_PERMISSIONS,
    "ObjectNotFound": Status.NOT_ASSESSED,
}


class CheckResult(Record):
    """One assessed check. Observed values only, never raw command output."""

    check_id: str
    status: Status
    expected: str
    observed: str
    collected_at: AwareDatetime = Field(default_factory=lambda: datetime.now(UTC))


def _rows(output: str) -> list[dict[str, Any]]:
    """Normalize PowerShell JSON (one object or a list) to a list of objects."""
    lines = (line.strip().lstrip("\ufeff") for line in output.splitlines())
    candidates = [line for line in lines if line.startswith(("{", "["))]
    if not candidates:
        raise ValueError("No JSON in probe output")
    data = json.loads(candidates[-1])
    items = data if isinstance(data, list) else [data]
    if not items or not all(isinstance(item, dict) for item in items):
        raise ValueError("Unexpected JSON shape")
    return items


class Check(ABC):
    """A read-only check: run one fixed probe, then evaluate its output."""

    id: ClassVar[str]
    title: ClassVar[str]
    system: ClassVar[str]
    probe: ClassVar[Probe]
    expected: ClassVar[str]
    needs_admin: ClassVar[bool] = False

    @abstractmethod
    def evaluate(self, rows: list[dict[str, Any]]) -> tuple[Status, str]:
        """Map parsed probe output to a status and a short observed value."""

    def _result(self, status: Status, observed: str) -> CheckResult:
        return CheckResult(
            check_id=self.id,
            status=status,
            expected=self.expected,
            observed=observed,
        )

    def run(self, runner: Runner = run_probe, system: str | None = None) -> CheckResult:
        """Execute the check. Failures to collect are never reported as FAIL."""
        if (system or detect().system) != self.system:
            return self._result(Status.NOT_APPLICABLE, f"Requires {self.system}")
        result = runner(self.probe)
        failure = _FAILURES.get(result.status)
        if failure:
            return self._result(failure, f"Probe {result.status}")
        try:
            rows = _rows(result.output)
        except ValueError:
            return self._result(Status.ERROR, "Unparseable probe output")
        if "error" in rows[0]:
            category = str(rows[0]["error"])
            status = _CATEGORIES.get(category, Status.ERROR)
            return self._result(status, f"Cmdlet error: {category[:40]}")
        status, observed = self.evaluate(rows)
        return self._result(status, observed)


REGISTRY: dict[str, Check] = {}
T = TypeVar("T", bound=Check)


def register(cls: type[T]) -> type[T]:
    """Class decorator adding one instance to the registry."""
    REGISTRY[cls.id] = cls()
    return cls
