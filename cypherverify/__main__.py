"""Package entry point: `python -m cypherverify` behaves like the
`cypherverify` console script, including the exit code."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
