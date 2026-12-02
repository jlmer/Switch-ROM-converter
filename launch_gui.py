"""Desktop entry point for the native bundles."""
from pathlib import Path
import sys

from nxconvert.gui import main

if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--smoke-test":
        from nxconvert.smoke import run

        run(Path(sys.argv[2]))
    else:
        raise SystemExit(main())
