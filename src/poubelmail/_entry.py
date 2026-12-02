"""Console-script entry point.

The server dependencies are an optional extra; this thin wrapper turns a missing
dependency into a readable message instead of a traceback.
"""

from __future__ import annotations

import sys


def main() -> None:
    try:
        from poubelmail.cli import cli
    except ImportError as exc:  # pragma: no cover - depends on the environment
        sys.exit(
            f"poubelmail: the server dependencies are missing ({exc}).\n"
            "Install them with: pip install 'poubelmail[server]'"
        )
    cli()


if __name__ == "__main__":  # pragma: no cover
    main()
