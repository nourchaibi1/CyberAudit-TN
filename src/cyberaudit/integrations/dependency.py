"""Compare the optional distribution to the previously authenticated 0.9.4 files."""

from pathlib import Path

from cyberaudit.evidence.integrity import digest, local

BASELINE = "c8cf8a5a7b46e4f94d7b57601732a2359651c878e93ad95b3cf8684d0887a2d5"
PINS = {
    "HardeningKitty.psm1": "01eba5f0f4f11fa21616946bd9ea7eccd56079abb9cafdc7b8e7c60c75f63aee",
    "HardeningKitty.psd1": "9789ff549f0e9d4fff0d1dd31620459b9af3bb47968d202a83c24b0ea5641bde",
    "LICENSE": "113588f4cbc8ee7cac9ae1725d9934a95ef084a16e4008fec776bb9a0113575b",
    "lists/finding_list_0x6d69636b_user.csv": BASELINE,
    "lists/hardeningkitty_lists_manifest.psd1": "2762b4e3876d2f583131d970e9c4a28ac8cd09f9b8a5501cedc3d814ca3fa44d",
    "lists/hardeningkitty_lists_manifest.psd1.p7s": "7109619075ae6709413bbc66ca8c00903b8f9b2e1e8c171a6daf759a4b0d3c4f",
}


def inspect_distribution(root: Path) -> str:
    local(root)
    for name, expected in PINS.items():
        path = root / name
        local(path)
        if path.stat().st_size > 2_000_000 or digest(path).sha256 != expected:
            raise ValueError("Unrecognized file: " + name)
    return "scip ag / HardeningKitty 0.9.4 / MIT / pinned user list and distribution files match"
