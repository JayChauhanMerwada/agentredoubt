"""CLI entrypoint when executed as `python -m agentredoubt`."""

import sys
from agentredoubt.cli.main import cli

if __name__ == "__main__":
    sys.exit(cli())
