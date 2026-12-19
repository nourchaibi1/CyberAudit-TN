"""Platform detection without collecting device identifiers."""

import platform
from typing import Literal

from pydantic import BaseModel, ConfigDict


class Environment(BaseModel):
    """Runtime metadata suitable for display."""

    model_config = ConfigDict(frozen=True)
    system: Literal["Windows", "Linux", "Unsupported"]
    release: str
    architecture: str
    python: str


def detect() -> Environment:
    """Identify supported OS families explicitly."""
    name = platform.system()
    return Environment(
        system="Windows"
        if name == "Windows"
        else "Linux"
        if name == "Linux"
        else "Unsupported",
        release=platform.release(),
        architecture=platform.machine(),
        python=platform.python_version(),
    )
