"""CLI entrypoint when executed as `python -m agentdoctor`."""

import sys
from agentdoctor.cli.main import cli

if __name__ == "__main__":
    sys.exit(cli())
