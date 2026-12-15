#!/usr/bin/env python3
"""Compare the ZIP 333 public keys with the Bonsai reference implementation.

Needs Cargo, and only the Python standard library.
"""

import json
import subprocess
from pathlib import Path


CRATE = Path(__file__).resolve().parent
VECTORS = CRATE.parent / "test-vectors" / "json" / "zip_0333.json"


def main():
    _, header, *data = json.loads(VECTORS.read_text())
    columns = header[0].split(", ")
    rows = [dict(zip(columns, row)) for row in data]
    if not rows:
        raise SystemExit("No ZIP 333 test vectors found")

    inputs = "".join("{mode} {k} {s}\n".format(**row) for row in rows)
    result = subprocess.run(
        [
            "cargo",
            "run",
            "--quiet",
            "--locked",
            "--release",
            "--manifest-path",
            str(CRATE / "Cargo.toml"),
        ],
        input=inputs,
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    )
    if result.stdout.splitlines() != [row["public_key"] for row in rows]:
        raise SystemExit("Bonsai public keys differ")
    print(f"All {len(rows)} public keys match")


if __name__ == "__main__":
    main()
