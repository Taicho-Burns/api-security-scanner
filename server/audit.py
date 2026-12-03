"""Write one row to the audit log: who did what, to which target, from where."""
from __future__ import annotations

from flask import g, session

from .models import AuditLog
from .security import client_ip


def record(action: str, *, status: str = "ok", target: str = "", detail: str = "",
           project_id: int | None = None, user_id: int | None = None) -> None:
    """Add an audit row and commit it straight away, so it is kept even if
    the rest of the request fails later."""
    g.db.add(AuditLog(
        # Without an explicit user id, use the logged-in user (None for machines).
        user_id=user_id if user_id is not None else session.get("uid"),
        project_id=project_id, action=action, status=status,
        target=target[:500], ip=client_ip(), detail=detail[:2000]))   # cut to the column sizes
    g.db.commit()
