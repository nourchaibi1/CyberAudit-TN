"""Only explicitly registered diagnostics may launch a process."""

import subprocess
import sys
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal


class Diagnostic(StrEnum):
    """Fixed local runtime checks."""

    PYTHON_VERSION = "python-version"


@dataclass(frozen=True)
class Result:
    """Normalized outcome without raw error streams."""

    status: Literal["OK", "MISSING", "TIMEOUT", "INSUFFICIENT_PERMISSIONS", "ERROR"]
    output: str = ""
    returncode: int | None = None


def execute(task: Diagnostic, *, timeout: float = 5) -> Result:
    """Run a bounded diagnostic without shell, interactive input or elevation."""
    if task is not Diagnostic.PYTHON_VERSION or not 0 < timeout <= 30:
        raise ValueError("Invalid diagnostic or timeout")
    if getattr(sys, "frozen", False) or not sys.executable:
        return Result("MISSING")
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-S", "--version"],
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return Result("MISSING")
    except PermissionError:
        return Result("INSUFFICIENT_PERMISSIONS")
    except subprocess.TimeoutExpired:
        return Result("TIMEOUT")
    except OSError:
        return Result("ERROR")
    if proc.returncode:
        return Result("ERROR", returncode=proc.returncode)
    return Result("OK", proc.stdout.strip(), 0)
