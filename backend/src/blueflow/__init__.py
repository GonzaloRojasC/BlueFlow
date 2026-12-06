"""BlueFlow: defensive multi-agent incident response on the Claude Agent SDK."""

__version__ = "0.1.0"


def main() -> None:
    """CLI entry point (``blueflow run``)."""
    from blueflow.cli import main as cli_main

    raise SystemExit(cli_main())
