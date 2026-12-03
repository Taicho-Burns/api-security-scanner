"""API Security Scanner — the scanning engine.

Used in three places, all through engine.run_scan():
  * Phase 1 (CI mode): the GitHub Action runs `python -m scanner` inside the CI runner.
  * Phase 2 (agent mode): agent/agent.py runs the same checks on the owner's machine.
  * The one-command demo (python -m demo) runs both inside one window.
"""
__version__ = "1.1.0"   # also sent in the scanner's User-Agent header
