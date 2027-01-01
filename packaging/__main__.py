"""Top-level entry point for the portable .pyz zipapp.

The release workflow copies this file to the root of the staging tree
before running `python -m zipapp`. It must propagate the CLI's return
value as the process exit code: a failed verification has to exit
nonzero so that scripts and CI steps can trust the exit status, not
just the printed verdict. (Building the zipapp with
`python -m zipapp -m "cypherverify.cli:main"` instead generates a
`__main__.py` that calls main() and discards its return value, which
made every verification — passed or failed — exit 0.)
"""

import sys

from cypherverify.cli import main

if __name__ == "__main__":
    sys.exit(main())
