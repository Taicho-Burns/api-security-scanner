"""Allows `python -m demo`. Checks the basics first, so a missing package or
an old Python gives a one-line explanation instead of a traceback."""
import sys

if sys.version_info < (3, 10):
    sys.exit("The demo needs Python 3.10 or newer (this is Python %d.%d)." % sys.version_info[:2])

try:
    from .launcher import main
except ImportError as e:   # e.g. Flask not installed yet
    sys.exit(f"A required Python package is missing ({e.name}). Install them with:\n"
             f"    python -m pip install -r requirements.txt")

raise SystemExit(main())
