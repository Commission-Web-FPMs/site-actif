"""Bind reviewed OIDC subjects or provision a reviewed new member profile."""

import argparse
import json
import os
import re
import sys
from collections import Counter

from sqlalchemy import inspect
from sqlalchemy.exc import SQLAlchemyError

os.environ["FIREBASE_SYNC_ENABLED"] = "false"

from wsgi import OIDCIdentity, User, _utcnow, app, db, valid_subject


def new_member(record, *, apply=False):
    """Create only the local profile for an existing, independently verified identity."""
    if not isinstance(record, dict) or set(record) != {"issuer", "sub", "email"}:
        raise ValueError("Invalid member fields")
    issuer = app.config["OIDC_ISSUER"]
    address = record["email"]
    if (record["issuer"] != issuer or not valid_subject(record["sub"])
            or not isinstance(address, str) or len(address) > 255
            or not re.fullmatch(r"[A-Za-z0-9_+%-]+(?:\.[A-Za-z0-9_+%-]+)*@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", address)):
        raise ValueError("Invalid reviewed member")
    address = address.lower()
    subject = record["sub"].encode()
    existing = db.session.execute(db.select(User).join(OIDCIdentity).where(
        OIDCIdentity.issuer == issuer.encode(), OIDCIdentity.subject == subject,
    )).scalar_one_or_none()
    if existing is not None:
        same = (existing.email.lower() == address and existing.is_confirmed
                and existing.role == "user")
        db.session.rollback()
        return ({"unchanged": 1}, False) if same else ({"conflict": 1}, True)
    if db.session.execute(db.select(User.id).where(
            db.func.lower(db.func.trim(User.email)) == address).limit(1)).first():
        db.session.rollback()
        return {"manual_review": 1}, True
    if not apply:
        db.session.rollback()
        return {"candidate": 1}, False
    if app.config["ACTIF_VALIDATION"] or app.config["ACTIF_REVIEW"]:
        raise ValueError("New members cannot be provisioned during validation")
    # No local password and no role supplied by the caller. A concurrent
    # registration must satisfy BOTH unique constraints in this transaction.
    member = User(email=address, password_hash="!", role="user",
                  is_confirmed=True, confirmed_at=_utcnow())
    db.session.add(member)
    db.session.flush()
    db.session.add(OIDCIdentity(user_id=member.id, issuer=issuer.encode(), subject=subject))
    db.session.commit()
    return {"created": 1}, False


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
    parser.add_argument("--new-member", action="store_true",
                        help="One reviewed new user profile for an existing SSO identity")
    args = parser.parse_args()
    if args.new_member and (args.prepare_schema or args.approved_admins):
        parser.error("--new-member cannot grant admin rights or change the schema")
    with app.app_context():
        try:
            if args.prepare_schema:
                if not inspect(db.engine).has_table("users"):
                    raise ValueError("Missing source schema")
                OIDCIdentity.__table__.create(db.engine, checkfirst=True)
                return 0
            if args.new_member:
                counts, rejected = new_member(json.load(sys.stdin), apply=args.apply)
            else:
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
