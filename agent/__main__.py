"""Allows `python -m agent ...`: Python runs this file for `-m agent`."""
from .agent import main

raise SystemExit(main())
