"""Initialise exclusively an empty, isolated validation database."""

import os
from datetime import timedelta

from sqlalchemy import inspect, text

os.environ["FIREBASE_SYNC_ENABLED"] = "false"

from wsgi import PCSession, User, _upsert_pc_state, _utcnow, app, db


def initialize():
    if not app.config["ACTIF_VALIDATION"] or app.config["ACTIF_REVIEW"]:
        raise RuntimeError("Validation mode required")
    tables = set(inspect(db.engine).get_table_names())
    if tables:
        if tables == set(db.metadata.tables) | {"actif_validation"}:
            if db.session.execute(text("SELECT version FROM actif_validation")).scalar_one() == 1:
                return "already initialized"
        raise RuntimeError("Existing or incomplete database, refusing to initialize")
    db.create_all()
    db.session.execute(text("CREATE TABLE actif_validation (version INTEGER PRIMARY KEY)"))
    now = _utcnow()
    for role in ("user", "admin"):
        db.session.add(User(
            email=f"demo-{role}@example.invalid", password_hash="!",
            role=role, is_confirmed=True, confirmed_at=now,
        ))
    for number, status in enumerate(("active", "verrouille", "offline"), start=1):
        _upsert_pc_state(f"DEMO-{number}", status, "demo" if number < 3 else None, now)
    db.session.add(PCSession(
        pc_id="DEMO-3", username="demo", started_at=now - timedelta(hours=2),
        ended_at=now - timedelta(hours=1),
    ))
    db.session.execute(text("INSERT INTO actif_validation (version) VALUES (1)"))
    db.session.commit()
    return "validation database initialized"


if __name__ == "__main__":
    with app.app_context():
        print(initialize())
