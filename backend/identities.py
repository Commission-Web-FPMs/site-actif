"""Bind reviewed issuer / subject pairs without exporting identities or editing users."""

import argparse
import json
import os
import sys
from collections import Counter

from sqlalchemy import inspect
from sqlalchemy.exc import SQLAlchemyError

os.environ["FIREBASE_SYNC_ENABLED"] = "false"

from wsgi import OIDCIdentity, User, app, db, valid_subject


def reconcile(records, *, apply=False, approved_admins=False):
    if not isinstance(records, list):
        raise ValueError("Expected a JSON array")
    issuer = app.config["OIDC_ISSUER"]
    bindings = {}
    subjects = {}
    has_table = inspect(db.engine).has_table(OIDCIdentity.__tablename__)
    if has_table:
        for binding in db.session.execute(db.select(OIDCIdentity)).scalars():
            key = (binding.issuer, binding.subject)
            bindings[binding.user_id] = key
            subjects[key] = binding.user_id
    users = {u.id: u for u in db.session.execute(db.select(User)).scalars()}
    counts = Counter(users=len(users), linked=len(bindings), requested=len(records))
    staged = []
    seen_ids, seen_keys = set(), set()
    for record in records:
        if not isinstance(record, dict) or set(record) != {"user_id", "issuer", "sub"}:
            raise ValueError("Invalid input fields")
        user_id, subject = record["user_id"], record["sub"]
        if type(user_id) is not int or record["issuer"] != issuer or not valid_subject(subject):
            raise ValueError("Invalid identifier, issuer or subject")
        key = (issuer.encode(), subject.encode())
        user = users.get(user_id)
        if user_id in seen_ids or key in seen_keys:
            counts["duplicate"] += 1
        elif not user:
            counts["unknown_user"] += 1
        elif bindings.get(user_id) == key:
            counts["unchanged"] += 1
        elif user_id in bindings or key in subjects:
            counts["conflict"] += 1
        elif not user.is_confirmed:
            counts["inactive"] += 1
        elif user.role == "admin" and not approved_admins:
            counts["manual_review"] += 1
        else:
            staged.append(OIDCIdentity(user_id=user_id, issuer=key[0], subject=key[1]))
        seen_ids.add(user_id)
        seen_keys.add(key)

    counts["candidate"] = len(staged)
    counts["unmapped"] = len(users) - len(bindings)
    rejected = len(records) != len(staged) + counts["unchanged"]
    if apply and not rejected and staged:
        if not has_table:
            raise ValueError("Binding schema not installed")
        db.session.add_all(staged)
        db.session.commit()
        counts["applied"] = len(staged)
    else:
        db.session.rollback()
    return dict(counts), rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--prepare-schema", action="store_true")
    mode.add_argument("--apply", action="store_true")
    parser.add_argument("--approved-admins", action="store_true")
    args = parser.parse_args()
    with app.app_context():
        try:
            if args.prepare_schema:
                if not inspect(db.engine).has_table("users"):
                    raise ValueError("Missing source schema")
                OIDCIdentity.__table__.create(db.engine, checkfirst=True)
                return 0
            counts, rejected = reconcile(
                json.load(sys.stdin), apply=args.apply, approved_admins=args.approved_admins,
            )
            print(json.dumps(counts, sort_keys=True))
            return 2 if rejected else 0
        except (ValueError, SQLAlchemyError):
            db.session.rollback()
            print("No bindings committed. Check input, database and schema.", file=sys.stderr)
            return 1


if __name__ == "__main__":
    sys.exit(main())
