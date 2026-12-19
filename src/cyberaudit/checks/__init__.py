"""Native check registry. Importing this package registers all checks."""

from cyberaudit.checks import windows as _windows  # noqa: F401
from cyberaudit.checks.base import REGISTRY, Check, CheckResult

__all__ = ["REGISTRY", "Check", "CheckResult"]
