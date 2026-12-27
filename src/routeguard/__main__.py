"""Makes `python -m routeguard` work, so that the VS Code extension only has to know which Python to use."""

from routeguard.cli import app

app(prog_name="routeguard")
