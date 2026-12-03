"""Allows `python -m scanner ...`: Python runs this file for `-m scanner`."""
from .cli import main

raise SystemExit(main())
