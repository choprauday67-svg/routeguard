"""Run the tests on every FastAPI version RouteGuard supports.

python scripts/test_matrix.py [pytest arguments]

Each version gets its own environment in .venvs/, which is reused next time.
"""

import subprocess
import sys
from pathlib import Path

VERSIONS = ["0.115.6", "0.165.2", "0.168.5"]
ROOT = Path(__file__).resolve().parents[1]


def run(version: str, pytest_args: list[str]) -> bool:
    folder = ROOT / ".venvs" / f"fastapi-{version}"
    python = folder / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    if not python.exists():
        subprocess.run([sys.executable, "-m", "venv", folder], check=True)
    pip = [python, "-m", "pip", "install", "-q", "--disable-pip-version-check"]
    subprocess.run([*pip, "-e", f"{ROOT}[dev]", f"fastapi=={version}"], check=True)
    print(f"\n=== FastAPI {version}", flush=True)
    return subprocess.run([python, "-m", "pytest", "-q", *pytest_args], cwd=ROOT).returncode == 0


results = {version: run(version, sys.argv[1:]) for version in VERSIONS}
print()
for version, passed in results.items():
    print(f"FastAPI {version}: {'passed' if passed else 'FAILED'}")
sys.exit(0 if all(results.values()) else 1)
