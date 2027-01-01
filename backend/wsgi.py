import hmac
import re

import public_states
from sqlalchemy.engine import make_url
import json
import logging
import os
import smtplib
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps

from urllib.parse import urlsplit
from uuid import uuid4

from authlib.common.errors import AuthlibBaseError
from authlib.integrations.flask_client import OAuth
from flask import Flask, current_app, jsonify, redirect, request, session
from requests.exceptions import RequestException
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.dialects import mysql
from sqlalchemy.exc import OperationalError, ProgrammingError, SQLAlchemyError
from sqlalchemy import or_, text

db = SQLAlchemy()
logger = logging.getLogger(__name__)
USER_ID = db.Integer().with_variant(mysql.INTEGER(unsigned=True), "mysql")


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(USER_ID, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(
        db.Enum("user", "admin", name="user_roles"), nullable=False, default="user"
    )
    is_confirmed = db.Column(db.Boolean, nullable=False, default=False)
    confirmation_sent_at = db.Column(db.DateTime, nullable=True)
    confirmed_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, server_default=db.func.now(), nullable=False)
    updated_at = db.Column(
        db.DateTime,
        server_default=db.func.now(),
        onupdate=db.func.now(),
        nullable=False,
    )

    def to_dict(self):
        return {
            "id": self.id,
            "email": self.email,
            "role": self.role,
            "is_confirmed": self.is_confirmed,
        }


class OIDCIdentity(db.Model):
    """Only operator-approved bindings may connect an identity to a local role."""

    __tablename__ = "oidc_identities"
    id = db.Column(db.String(32), primary_key=True, default=lambda: uuid4().hex)
    user_id = db.Column(USER_ID, db.ForeignKey("users.id"), nullable=False, unique=True)
    # MySQL's default text collation can equate distinct opaque OIDC subjects.
    issuer = db.Column(db.LargeBinary().with_variant(mysql.VARBINARY(512), "mysql"), nullable=False)
    subject = db.Column(db.LargeBinary().with_variant(mysql.VARBINARY(255), "mysql"), nullable=False)
    __table_args__ = (db.UniqueConstraint("issuer", "subject", name="uq_oidc_identity"),)


def valid_subject(subject):
    return (
        isinstance(subject, str) and 1 <= len(subject) <= 255
        and subject.isascii() and subject.isprintable() and bool(subject.strip())
    )


class PCState(db.Model):
    __tablename__ = "pc_states"

    id = db.Column(db.Integer, primary_key=True)
    pc_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    current_user = db.Column(db.String(255), nullable=True)
    status = db.Column(db.String(64), nullable=False, default="unknown")
    last_seen = db.Column(db.DateTime, nullable=False, index=True)
    last_event_at = db.Column(db.DateTime, nullable=False)
    created_at = db.Column(db.DateTime, server_default=db.func.now(), nullable=False)
    updated_at = db.Column(
        db.DateTime,
        server_default=db.func.now(),
        onupdate=db.func.now(),
        nullable=False,
    )

    def to_dict(self, include_user: bool):
        return {
            "id": self.pc_id,
            "lastSeen": _to_epoch_ms(self.last_seen),
            "statut": self.status,
            "user": self.current_user if include_user and self.current_user else "---",
        }


class PCSession(db.Model):
    __tablename__ = "pc_sessions"

    id = db.Column(db.Integer, primary_key=True)
    pc_id = db.Column(db.String(64), nullable=False, index=True)
    username = db.Column(db.String(255), nullable=False, index=True)
    started_at = db.Column(db.DateTime, nullable=False, index=True)
    ended_at = db.Column(db.DateTime, nullable=True, index=True)
    created_at = db.Column(db.DateTime, server_default=db.func.now(), nullable=False)

    def to_dict(self):
        return {
            "id": self.id,
            "pc_id": self.pc_id,
            "username": self.username,
            "started_at": _to_iso(self.started_at),
            "ended_at": _to_iso(self.ended_at),
            "duration_seconds": self.duration_seconds(),
            "is_open": self.ended_at is None,
        }

    def duration_seconds(self, reference: datetime | None = None) -> int:
        end_time = self.ended_at or reference or _utcnow()
        return max(0, int((end_time - self.started_at).total_seconds()))


class PCActivityEvent(db.Model):
    __tablename__ = "pc_activity_events"

    id = db.Column(db.Integer, primary_key=True)
    pc_id = db.Column(db.String(64), nullable=False)
    previous_username = db.Column(db.String(255))
    username = db.Column(db.String(255))
    previous_status = db.Column(db.String(64))
    status = db.Column(db.String(64), nullable=False)
    occurred_at = db.Column(db.DateTime, nullable=False, index=True)

    def to_dict(self):
        return {
            "pc_id": self.pc_id,
            "previous_username": self.previous_username,
            "username": self.username,
            "previous_status": self.previous_status,
            "status": self.status,
            "occurred_at": _to_iso(self.occurred_at),
        }


class UserActivityAlert(db.Model):
    __tablename__ = "user_activity_alerts"

    id = db.Column(db.Integer, primary_key=True)
    owner_user_id = db.Column(USER_ID, db.ForeignKey("users.id"), nullable=False, index=True)
    monitored_username = db.Column(db.String(255), nullable=False, index=True)
    created_at = db.Column(db.DateTime, server_default=db.func.now(), nullable=False)
    updated_at = db.Column(
        db.DateTime,
        server_default=db.func.now(),
        onupdate=db.func.now(),
        nullable=False,
    )

    __table_args__ = (
        db.UniqueConstraint(
            "owner_user_id",
            "monitored_username",
            name="uq_user_activity_alert_owner_target",
        ),
    )


class ObservedUser(db.Model):
    __tablename__ = "observed_users"

    id = db.Column(db.Integer, primary_key=True)
    normalized_username = db.Column(db.String(255), nullable=False, unique=True, index=True)
    display_username = db.Column(db.String(255), nullable=False)
    first_seen_at = db.Column(db.DateTime, nullable=False)
    last_seen_at = db.Column(db.DateTime, nullable=False, index=True)
    last_pc_id = db.Column(db.String(64), nullable=True)
    last_status = db.Column(db.String(64), nullable=True)
    created_at = db.Column(db.DateTime, server_default=db.func.now(), nullable=False)
    updated_at = db.Column(
        db.DateTime,
        server_default=db.func.now(),
        onupdate=db.func.now(),
        nullable=False,
    )


def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
    app.config["SQLALCHEMY_DATABASE_URI"] = os.environ["DATABASE_URL"]
    app.config.setdefault("SQLALCHEMY_TRACK_MODIFICATIONS", False)
    if len(app.secret_key) < 32:
        raise RuntimeError("SECRET_KEY must contain at least 32 characters")
    base = os.environ["PUBLIC_BASE_URL"]
    issuer = os.environ["OIDC_ISSUER"]
    for url in (base, issuer):
        parts = urlsplit(url)
        if (parts.scheme != "https" or not parts.hostname or parts.username is not None
                or parts.query or parts.fragment or len(url.encode()) > 512):
            raise RuntimeError("Invalid public or issuer URL")
    if urlsplit(base).path or not issuer.endswith("/"):
        raise RuntimeError("PUBLIC_BASE_URL must be an origin and OIDC_ISSUER must end in /")
    validation = os.getenv("ACTIF_VALIDATION", "true").strip().lower()
    if validation not in ("true", "false"):
        raise RuntimeError("ACTIF_VALIDATION must be true or false")
    app.config.update(
        ACTIF_VALIDATION=validation == "true",
        PUBLIC_BASE_URL=base,
        OIDC_ISSUER=issuer,
        SESSION_COOKIE_NAME="__Host-actif",
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        SESSION_REFRESH_EACH_REQUEST=False,
        MAX_CONTENT_LENGTH=64 * 1024,
        SQLALCHEMY_ENGINE_OPTIONS={"pool_pre_ping": True, "hide_parameters": True},
    )
    app.config.setdefault(
        "PC_EVENT_RETENTION_DAYS",
        int(os.getenv("PC_EVENT_RETENTION_DAYS", "548")),
    )
    app.config.setdefault(
        "PC_ACTIVE_STATUSES",
        {
            status.strip().lower()
            for status in os.getenv("PC_ACTIVE_STATUSES", "active,actif").split(",")
            if status.strip()
        },
    )
    app.config.setdefault(
        "PC_OFFLINE_AFTER_SECONDS",
        _env_int("PC_OFFLINE_AFTER_SECONDS", 120),
    )
    app.config.setdefault("PC_INGEST_TOKEN", os.getenv("PC_INGEST_TOKEN", "").strip())
    app.config.setdefault("FIREBASE_SYNC_ENABLED", _env_bool("FIREBASE_SYNC_ENABLED", False))
    app.config.setdefault(
        "FIREBASE_PCS_URL",
        os.getenv("FIREBASE_PCS_URL", "").strip(),
    )
    app.config.setdefault(
        "FIREBASE_SYNC_INTERVAL_SECONDS",
        _env_int("FIREBASE_SYNC_INTERVAL_SECONDS", 15),
    )
    app.config.setdefault("MAIL_ENABLED", _env_bool("MAIL_ENABLED", False))
    app.config.setdefault("MAIL_HOST", os.getenv("MAIL_HOST", "").strip())
    app.config.setdefault("MAIL_PORT", _env_int("MAIL_PORT", 587))
    app.config.setdefault("MAIL_USERNAME", os.getenv("MAIL_USERNAME", "").strip())
    app.config.setdefault("MAIL_PASSWORD", os.getenv("MAIL_PASSWORD", "").strip())
    app.config.setdefault("MAIL_USE_TLS", _env_bool("MAIL_USE_TLS", True))
    app.config.setdefault("MAIL_USE_SSL", _env_bool("MAIL_USE_SSL", False))
    app.config.setdefault(
        "MAIL_FROM",
        os.getenv("MAIL_FROM", os.getenv("MAIL_USERNAME", "")).strip(),
    )

    if app.config["ACTIF_VALIDATION"]:
        app.config.update(FIREBASE_SYNC_ENABLED=False, MAIL_ENABLED=False, PC_INGEST_TOKEN="")
    review = os.getenv("ACTIF_REVIEW_DATABASE", "")
    app.config["ACTIF_REVIEW"] = bool(review)
    app.config["ACTIF_PUBLIC_LIVE"] = _env_bool("ACTIF_PUBLIC_LIVE", False)
    if review:
        if (not re.fullmatch(r"actif_review_[0-9]{8}", review) or not app.config["ACTIF_VALIDATION"]
                or base != "https://actif-main.web.magellan.fpms.ac.be"):
            raise ValueError("Unexpected review target")
        app.config["SQLALCHEMY_DATABASE_URI"] = make_url(os.environ["DATABASE_URL"]).set(database=review)
    if app.config["ACTIF_PUBLIC_LIVE"] and (not app.config["ACTIF_VALIDATION"] or base not in (
        "https://actif-main.web.magellan.fpms.ac.be", "https://actif-dev.web.magellan.fpms.ac.be",
    )):
        raise ValueError("Live bridge only permitted before cutover")
    db.init_app(app)
    register_routes(app)
    if not app.config["ACTIF_VALIDATION"]:
        _start_firebase_sync_loop(app)
    return app


def register_routes(app: Flask):
    @app.cli.command("retention-report")
    def retention_report():
        """Print aggregate counts without modifying a workstation or a user."""
        print(json.dumps(_retention_report(), sort_keys=True))

    issuer = app.config["OIDC_ISSUER"]
    client_id = os.environ["OIDC_CLIENT_ID"]
    client_secret = os.environ["OIDC_CLIENT_SECRET"]
    if not client_id or not client_secret:
        raise RuntimeError("Missing OIDC credentials")
    oidc = OAuth(app).register(
        name="authentik",
        client_id=client_id,
        client_secret=client_secret,
        server_metadata_url=issuer + ".well-known/openid-configuration",
        client_kwargs={
            "scope": "openid email profile",
            "code_challenge_method": "S256",
            "default_timeout": 8,
        },
    )

    @app.before_request
    def guard_writes():
        if request.method in {"GET", "HEAD", "OPTIONS"}:
            return
        if request.path == "/api/pcs/heartbeat":
            return
        if request.headers.get("Origin") != app.config["PUBLIC_BASE_URL"]:
            return jsonify(error="invalid_origin"), 403
        if app.config["ACTIF_VALIDATION"] and request.path != "/api/auth/logout":
            return jsonify(error="read_only"), 403

    @app.after_request
    def private_response(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/api/health")
    @app.get("/health")
    def health():
        return jsonify(status="ok", validation=app.config["ACTIF_VALIDATION"], live=app.config["ACTIF_PUBLIC_LIVE"])

    @app.get("/api/ready")
    def ready():
        try:
            if app.config["ACTIF_VALIDATION"] and not app.config["ACTIF_REVIEW"]:
                if db.session.execute(text("SELECT version FROM actif_validation")).scalar_one() != 1:
                    return jsonify(status="unavailable"), 503
            for table in db.metadata.sorted_tables:
                db.session.execute(db.select(table).limit(0))
        except SQLAlchemyError:
            db.session.rollback()
            return jsonify(status="unavailable"), 503
        return jsonify(status="ok")

    @app.get("/api/auth/oidc/login")
    def login():
        session.clear()
        try:
            metadata = oidc.load_server_metadata()
            if metadata.get("issuer") != issuer:
                return jsonify(error="provider_mismatch"), 503
            return oidc.authorize_redirect(app.config["PUBLIC_BASE_URL"] + "/api/auth/oidc/callback")
        except (AuthlibBaseError, RequestException, ValueError):
            return jsonify(error="provider_unavailable"), 503

    @app.get("/api/auth/oidc/callback")
    def callback():
        try:
            token = oidc.authorize_access_token(
                claims_options={"iss": {"essential": True, "value": issuer}}, leeway=30,
            )
        except (AuthlibBaseError, RequestException, ValueError, KeyError):
            session.clear()
            return redirect("/login/?error=authentication", code=303)
        session.clear()
        claims = token.get("userinfo") if token.get("id_token") else None
        if not claims or claims.get("iss") != issuer or not valid_subject(claims.get("sub")):
            return redirect("/login/?error=authentication", code=303)
        identity = db.session.execute(
            db.select(OIDCIdentity).join(User).where(
                OIDCIdentity.issuer == issuer.encode(),
                OIDCIdentity.subject == claims["sub"].encode(),
                User.is_confirmed.is_(True),
            )
        ).scalar_one_or_none()
        if not identity:
            return redirect("/login/?error=access", code=303)
        session["identity"] = identity.id
        return redirect("/", code=303)

    @app.post("/api/auth/logout")
    def logout():
        session.clear()
        return jsonify(message="logout_successful")

    @app.get("/api/me")
    def get_current_user():
        user = _current_user_from_request()
        if not user:
            return jsonify({"error": "not_authenticated"}), 401
        return jsonify(user.to_dict())

    @app.get("/api/alerts/user-activity")
    @admin_required
    def get_user_activity_alerts():
        user = _current_user_from_request()

        try:
            alerts = (
                UserActivityAlert.query.filter_by(owner_user_id=user.id)
                .order_by(UserActivityAlert.monitored_username.asc())
                .all()
            )
            usernames = _list_known_usernames()
        except (OperationalError, ProgrammingError):
            logger.error("User activity alerts unavailable")
            return jsonify(
                {
                    "mail_enabled": _mail_is_configured(),
                    "recipient_email": user.email,
                    "selected_usernames": [],
                    "available_usernames": [],
                    "degraded": True,
                }
            )

        return jsonify(
            {
                "mail_enabled": _mail_is_configured(),
                "recipient_email": user.email,
                "selected_usernames": [alert.monitored_username for alert in alerts],
                "available_usernames": usernames,
            }
        )

    @app.put("/api/alerts/user-activity")
    @admin_required
    def update_user_activity_alerts():
        user = _current_user_from_request()

        payload = request.get_json() or {}
        raw_usernames = payload.get("usernames")
        if not isinstance(raw_usernames, list):
            return jsonify({"error": "usernames_list_required"}), 400

        usernames = []
        for raw_username in raw_usernames:
            normalized = _normalize_monitored_username(raw_username)
            if normalized and normalized not in usernames:
                usernames.append(normalized)

        try:
            UserActivityAlert.query.filter_by(owner_user_id=user.id).delete(synchronize_session=False)
            for username in usernames:
                db.session.add(
                    UserActivityAlert(
                        owner_user_id=user.id,
                        monitored_username=username,
                    )
                )
            db.session.commit()
        except (OperationalError, ProgrammingError):
            db.session.rollback()
            logger.error("Unable to persist user activity alerts")
            return jsonify({"error": "alerts_storage_unavailable"}), 503

        return jsonify(
            {
                "message": "alerts_updated",
                "mail_enabled": _mail_is_configured(),
                "selected_usernames": usernames,
            }
        )

    @app.get("/api/pcs")
    def get_pcs():
        if app.config["ACTIF_PUBLIC_LIVE"]:
            try:
                return jsonify(pcs=public_states.current(), live=True)
            except (RequestException, ValueError):
                return jsonify(pcs=[], degraded=True), 503
        user = _current_user_from_request()
        include_user = bool(user and user.role == "admin")
        try:
            states = PCState.query.order_by(PCState.pc_id.asc()).all()
        except (OperationalError, ProgrammingError):
            logger.error("PC state query unavailable")
            return jsonify({"pcs": [], "degraded": True})
        return jsonify({"pcs": [state.to_dict(include_user=include_user) for state in states]})

    @app.post("/api/pcs/heartbeat")
    def heartbeat():
        if not _is_valid_ingest_request():
            return jsonify({"error": "forbidden"}), 403

        try:
            pc_id, status, username, event_time = _parse_pc_sample(request.get_json(), _utcnow())
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        state, events = _upsert_pc_state(
            pc_id=pc_id,
            status=status,
            username=username,
            event_time=event_time,
        )

        db.session.commit()
        _dispatch_user_activity_notifications(events)
        return jsonify({"message": "heartbeat_recorded", "pc": state.to_dict(include_user=True)})

    @app.get("/api/admin/pcs/stats")
    @admin_required
    def get_admin_pc_stats():
        range_name = (request.args.get("range") or "week").strip().lower()
        period_start, period_end = _resolve_period(range_name)
        sessions = _sessions_overlapping(period_start, period_end).all()
        reference_now = _utcnow()

        stats_by_pc = {}
        stats_by_user = {}
        for session in sessions:
            duration = _overlap_seconds(
                session.started_at,
                session.ended_at or reference_now,
                period_start,
                period_end,
            )
            bucket = stats_by_pc.setdefault(
                session.pc_id,
                {
                    "pc_id": session.pc_id,
                    "total_active_seconds": 0,
                    "session_count": 0,
                    "distinct_users": set(),
                },
            )
            bucket["total_active_seconds"] += duration
            bucket["session_count"] += 1
            bucket["distinct_users"].add(session.username)

            user_bucket = stats_by_user.setdefault(
                session.username.casefold(),
                {
                    "username": session.username,
                    "total_active_seconds": 0,
                    "longest_session_seconds": 0,
                    "session_count": 0,
                    "distinct_pcs": set(),
                },
            )
            user_bucket["total_active_seconds"] += duration
            user_bucket["longest_session_seconds"] = max(
                user_bucket["longest_session_seconds"], duration
            )
            user_bucket["session_count"] += 1
            user_bucket["distinct_pcs"].add(session.pc_id)

        results = []
        for pc_id, bucket in stats_by_pc.items():
            results.append(
                {
                    "pc_id": pc_id,
                    "total_active_seconds": bucket["total_active_seconds"],
                    "session_count": bucket["session_count"],
                    "distinct_user_count": len(bucket["distinct_users"]),
                }
            )

        results.sort(
            key=lambda item: (
                item["total_active_seconds"],
                item["session_count"],
                item["pc_id"],
            ),
            reverse=True,
        )

        users = [
            {
                "username": bucket["username"],
                "total_active_seconds": bucket["total_active_seconds"],
                "longest_session_seconds": bucket["longest_session_seconds"],
                "session_count": bucket["session_count"],
                "pc_count": len(bucket["distinct_pcs"]),
            }
            for bucket in stats_by_user.values()
        ]
        users.sort(
            key=lambda user: (
                -user["total_active_seconds"],
                -user["longest_session_seconds"],
                user["username"].casefold(),
            )
        )

        return jsonify(
            {
                "range": range_name,
                "period": {
                    "start": _to_iso(period_start),
                    "end": _to_iso(period_end),
                },
                "pcs": results,
                "users": users[:10],
            }
        )

    @app.get("/api/admin/pcs/sessions")
    @admin_required
    def get_admin_pc_sessions():
        start = _parse_client_datetime(request.args.get("start"))
        end = _parse_client_datetime(request.args.get("end"))
        if not start or not end:
            return jsonify({"error": "start_and_end_required"}), 400
        if end <= start:
            return jsonify({"error": "invalid_period"}), 400

        query = _sessions_overlapping(start, end)

        pc_id = (request.args.get("pc_id") or "").strip()
        username = (request.args.get("user") or "").strip().lower()
        if pc_id:
            query = query.filter(PCSession.pc_id == pc_id)
        if username:
            query = query.filter(db.func.lower(PCSession.username) == username)

        sessions = query.order_by(PCSession.started_at.desc()).limit(500).all()
        activity_query = PCActivityEvent.query.filter(
            PCActivityEvent.occurred_at >= start,
            PCActivityEvent.occurred_at < end,
        )
        if pc_id:
            activity_query = activity_query.filter(PCActivityEvent.pc_id == pc_id)
        if username:
            activity_query = activity_query.filter(
                or_(
                    db.func.lower(PCActivityEvent.username) == username,
                    db.func.lower(PCActivityEvent.previous_username) == username,
                )
            )
        activities = activity_query.order_by(
            PCActivityEvent.occurred_at.desc(), PCActivityEvent.id.desc()
        ).limit(500).all()
        reference_now = _utcnow()

        return jsonify(
            {
                "period": {"start": _to_iso(start), "end": _to_iso(end)},
                "sessions": [
                    {
                        **session.to_dict(),
                        "overlap_seconds": _overlap_seconds(
                            session.started_at,
                            session.ended_at or reference_now,
                            start,
                            end,
                        ),
                    }
                    for session in sessions
                ],
                "activities": [activity.to_dict() for activity in activities],
            }
        )


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = _current_user_from_request()
        if not user:
            return jsonify({"error": "not_authenticated"}), 401
        if user.role != "admin":
            return jsonify({"error": "admin_required"}), 403
        return view(*args, **kwargs)

    return wrapped


def _current_user_from_request() -> User | None:
    binding = session.get("identity")
    if not binding:
        return None
    return db.session.execute(
        db.select(User).join(OIDCIdentity).where(
            OIDCIdentity.id == binding,
            OIDCIdentity.issuer == current_app.config["OIDC_ISSUER"].encode(),
            User.is_confirmed.is_(True),
        )
    ).scalar_one_or_none()


def _normalize_username(raw_value) -> str | None:
    value = str(raw_value or "").strip()
    if not value or value == "---":
        return None
    return value


def _normalize_monitored_username(raw_value) -> str | None:
    username = _normalize_username(raw_value)
    if not username:
        return None
    return username.lower()


def _is_active_status(status: str) -> bool:
    return status.strip().lower() in current_app.config["PC_ACTIVE_STATUSES"]


def _parse_client_datetime(raw_value) -> datetime | None:
    if type(raw_value) not in (int, float, str):
        return None
    try:
        if isinstance(raw_value, str):
            raw_value = raw_value.strip()
            if not raw_value:
                return None
            if not raw_value.isdigit():
                parsed = datetime.fromisoformat(raw_value.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    return parsed
                return parsed.astimezone(timezone.utc).replace(tzinfo=None)
        timestamp = float(raw_value)
        if timestamp > 10_000_000_000:
            timestamp /= 1000
        return datetime.fromtimestamp(timestamp, timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError, OSError):
        return None


def _parse_pc_sample(item, now, *, require_timestamp=False):
    if not isinstance(item, dict):
        raise ValueError("invalid_pc_sample")
    key = item.get("pc_id") or item.get("id")
    if type(key) not in (int, str) or not str(key).strip():
        raise ValueError("pc_id_required")
    pc_id = str(key).strip()
    status = item.get("statut") or item.get("status") or "unknown"
    username = item.get("user")
    if not isinstance(status, str) or (username is not None and not isinstance(username, str)):
        raise ValueError("invalid_pc_sample")
    for field, limit in ((pc_id, 64), (status, 64), (username or "", 255)):
        if len(field) > limit or any(ord(char) < 32 for char in field):
            raise ValueError("invalid_pc_sample")
    raw = item.get("last_seen", item.get("lastSeen"))
    if raw is None and not require_timestamp:
        when = now
    else:
        when = _parse_client_datetime(raw)
        if when is None or when.year < 1970 or when > now + timedelta(minutes=5):
            raise ValueError("invalid_timestamp")
    return pc_id, status.strip() or "unknown", _normalize_username(username), when


def _to_epoch_ms(value: datetime | None) -> int | None:
    if value is None:
        return None
    return int(value.replace(tzinfo=timezone.utc).timestamp() * 1000)


def _to_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.isoformat() + "Z"


def _resolve_period(range_name: str) -> tuple[datetime, datetime]:
    now = _utcnow()
    if range_name == "month":
        start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        return start, now

    start = now - timedelta(days=7)
    return start, now


def _overlap_seconds(
    start_a: datetime, end_a: datetime, start_b: datetime, end_b: datetime
) -> int:
    latest_start = max(start_a, start_b)
    earliest_end = min(end_a, end_b)
    if earliest_end <= latest_start:
        return 0
    return int((earliest_end - latest_start).total_seconds())


def _sessions_overlapping(start: datetime, end: datetime):
    return PCSession.query.filter(
        PCSession.started_at < end,
        or_(PCSession.ended_at.is_(None), PCSession.ended_at > start),
    )


def _sync_pc_session(pc_id: str, status: str, username: str | None, event_time: datetime):
    open_session = (
        PCSession.query.filter_by(pc_id=pc_id, ended_at=None)
        .order_by(PCSession.started_at.desc())
        .first()
    )
    is_active = _is_active_status(status)
    events = []

    if open_session and (
        not is_active or not username or open_session.username.lower() != username.lower()
    ):
        open_session.ended_at = max(open_session.started_at, event_time)
        events.append(
            {
                "event_type": "logout",
                "pc_id": pc_id,
                "username": open_session.username,
                "event_time": open_session.ended_at,
            }
        )
        open_session = None

    if is_active and username and open_session is None:
        db.session.add(
            PCSession(
                pc_id=pc_id,
                username=username,
                started_at=event_time,
            )
        )
        events.append(
            {
                "event_type": "login",
                "pc_id": pc_id,
                "username": username,
                "event_time": event_time,
            }
        )

    return events


def _upsert_pc_state(
    pc_id: str,
    status: str,
    username: str | None,
    event_time: datetime,
):
    state = PCState.query.filter_by(pc_id=pc_id).with_for_update().first()
    if state and event_time < state.last_seen:
        return state, []

    previous_username = state.current_user if state else None
    previous_status = state.status if state else None
    changed = (
        not state
        or (previous_username or "").lower() != (username or "").lower()
        or previous_status.lower() != status.lower()
    )
    if not state:
        state = PCState(
            pc_id=pc_id,
            current_user=username,
            status=status,
            last_seen=event_time,
            last_event_at=event_time,
        )
        db.session.add(state)
    else:
        state.current_user = username
        state.status = status
        state.last_seen = event_time
        state.last_event_at = event_time

    if changed and (previous_username or username):
        db.session.add(
            PCActivityEvent(
                pc_id=pc_id,
                previous_username=previous_username,
                username=username,
                previous_status=previous_status,
                status=status,
                occurred_at=_utcnow(),
            )
        )

    _record_observed_user(
        username=username,
        pc_id=pc_id,
        status=status,
        event_time=event_time,
    )

    events = _sync_pc_session(
        pc_id=pc_id,
        status=status,
        username=username,
        event_time=event_time,
    )
    return state, events


def _retention_report():
    """Only count old rows. Retention decisions are separate from ingestion."""
    retention_days = max(1, current_app.config["PC_EVENT_RETENTION_DAYS"])
    now = _utcnow()
    cutoff = now - timedelta(days=retention_days)
    return {
        "closed_sessions": PCSession.query.filter(PCSession.ended_at < cutoff).count(),
        "activity_events": PCActivityEvent.query.filter(PCActivityEvent.occurred_at < cutoff).count(),
        "stale_states": PCState.query.filter(
            PCState.last_seen < now - timedelta(days=min(retention_days, 70))
        ).count(),
    }


def _is_valid_ingest_request() -> bool:
    expected_token = current_app.config["PC_INGEST_TOKEN"]
    if current_app.config["ACTIF_VALIDATION"] or not expected_token:
        return False

    provided_token = (
        request.headers.get("X-PC-Token")
        or request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    )
    return hmac.compare_digest(provided_token.encode(), expected_token.encode())


def _utcnow() -> datetime:
    return datetime.utcnow()


def _env_bool(name: str, default: bool) -> bool:
    raw_value = os.getenv(name)
    if raw_value is None:
        return default

    value = raw_value.strip().lower()
    if not value:
        return default
    return value in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw_value = os.getenv(name)
    if raw_value is None:
        return default

    value = raw_value.strip()
    if not value:
        return default

    try:
        return int(value)
    except ValueError:
        logger.warning("Invalid integer for %s=%r, using default %s", name, raw_value, default)
        return default


def _list_known_usernames() -> list[str]:
    try:
        observed_usernames = [
            row.normalized_username
            for row in ObservedUser.query.order_by(ObservedUser.normalized_username.asc()).all()
        ]
        if observed_usernames:
            return observed_usernames
    except (OperationalError, ProgrammingError):
        logger.error("Observed users query unavailable")

    usernames = set()

    try:
        for value in db.session.query(PCSession.username).distinct().all():
            normalized = _normalize_monitored_username(value[0])
            if normalized:
                usernames.add(normalized)

        for value in db.session.query(PCState.current_user).distinct().all():
            normalized = _normalize_monitored_username(value[0])
            if normalized:
                usernames.add(normalized)
    except (OperationalError, ProgrammingError):
        logger.error("Known usernames query unavailable")
        return []

    return sorted(usernames)


def _record_observed_user(
    username: str | None,
    pc_id: str,
    status: str,
    event_time: datetime,
):
    normalized_username = _normalize_monitored_username(username)
    if not normalized_username or not username:
        return

    try:
        observed_user = ObservedUser.query.filter_by(
            normalized_username=normalized_username
        ).first()
    except (OperationalError, ProgrammingError):
        logger.error("Observed users table unavailable")
        return

    if not observed_user:
        db.session.add(
            ObservedUser(
                normalized_username=normalized_username,
                display_username=username,
                first_seen_at=event_time,
                last_seen_at=event_time,
                last_pc_id=pc_id,
                last_status=status,
            )
        )
        return

    observed_user.display_username = username
    observed_user.last_seen_at = event_time
    observed_user.last_pc_id = pc_id
    observed_user.last_status = status


def _start_firebase_sync_loop(app: Flask):
    if not app.config["FIREBASE_SYNC_ENABLED"] or not app.config["FIREBASE_PCS_URL"]:
        return

    def run():
        interval = max(5, int(app.config["FIREBASE_SYNC_INTERVAL_SECONDS"]))
        while True:
            try:
                with app.app_context():
                    _poll_firebase()
            except Exception:
                logger.error("Firebase sync loop failed")
            time.sleep(interval)

    threading.Thread(
        target=run,
        name="firebase-pc-sync",
        daemon=True,
    ).start()


def _poll_firebase():
    if current_app.config["ACTIF_VALIDATION"] or not current_app.config["FIREBASE_SYNC_ENABLED"]:
        return
    # GET_LOCK belongs to the physical MySQL connection. ORM commits may
    # return a different session connection to the pool between samples.
    with db.engine.connect() as lock:
        if lock.execute(text("SELECT GET_LOCK('firebase_pc_sync', 0)")).scalar() != 1:
            return
        try:
            _sync_pcs_from_firebase()
        finally:
            try:
                if lock.execute(text("SELECT RELEASE_LOCK('firebase_pc_sync')")).scalar() != 1:
                    lock.invalidate()
                    logger.error("Firebase lock release not confirmed")
            except SQLAlchemyError:
                lock.invalidate()
                raise


def _sync_pcs_from_firebase():
    if current_app.config["ACTIF_VALIDATION"]:
        return
    payload = _fetch_firebase_pcs()
    if not isinstance(payload, list):
        logger.warning("Unexpected Firebase payload type: %s", type(payload).__name__)
        return

    sync_now = _utcnow()
    offline_after = max(5, int(current_app.config["PC_OFFLINE_AFTER_SECONDS"]))

    for item in payload:
        try:
            pc_id, status, username, event_time = _parse_pc_sample(item, sync_now, require_timestamp=True)
        except ValueError:
            continue

        if (sync_now - event_time).total_seconds() > offline_after:
            status = "offline"

        _, events = _upsert_pc_state(
            pc_id=pc_id,
            status=status,
            username=username,
            event_time=event_time,
        )
        db.session.commit()
        _dispatch_user_activity_notifications(events)


def _fetch_firebase_pcs():
    if current_app.config["ACTIF_VALIDATION"]:
        return []
    url = current_app.config["FIREBASE_PCS_URL"]
    try:
        endpoint = urlsplit(url)
        if (endpoint.scheme != "https" or endpoint.username is not None
                or endpoint.port not in (None, 443) or endpoint.fragment
                or not endpoint.path.endswith(".json")
                or not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(firebaseio\.com|firebasedatabase\.app)",
                                    endpoint.hostname or "")
                or "\\" in url or any(c.isspace() for c in url)):
            raise ValueError("Invalid Firebase origin")
        return public_states.read_json(url, limit=1024 * 1024, timeout=10)
    except (RequestException, ValueError):
        logger.error("Firebase source unavailable or invalid")
        return []


def _mail_is_configured() -> bool:
    config = current_app.config
    if config["ACTIF_VALIDATION"] or not config["MAIL_ENABLED"]:
        return False
    if not config["MAIL_HOST"] or not config["MAIL_FROM"]:
        return False
    if config["MAIL_USE_SSL"] == config["MAIL_USE_TLS"]:
        return False
    return True


def _dispatch_user_activity_notifications(events: list[dict]):
    if not events or not _mail_is_configured():
        return

    for event in events:
        username_key = _normalize_monitored_username(event.get("username"))
        if not username_key:
            continue

        subscriptions = (
            db.session.query(UserActivityAlert, User.email)
            .join(User, User.id == UserActivityAlert.owner_user_id)
            .join(OIDCIdentity, OIDCIdentity.user_id == User.id)
            .filter(
                UserActivityAlert.monitored_username == username_key,
                User.is_confirmed.is_(True),
                User.role == "admin",
                OIDCIdentity.issuer == current_app.config["OIDC_ISSUER"].encode(),
            )
            .all()
        )
        for _subscription, recipient_email in subscriptions:
            _send_user_activity_email(
                recipient_email=recipient_email,
                username=event["username"],
                pc_id=event["pc_id"],
                event_type=event["event_type"],
                event_time=event["event_time"],
            )


def _send_user_activity_email(
    recipient_email: str,
    username: str,
    pc_id: str,
    event_type: str,
    event_time: datetime,
):
    if not _mail_is_configured():
        return
    config = current_app.config
    action_label = "connecté" if event_type == "login" else "déconnecté"
    subject = f"[Monitoring Magellan] {username} s'est {action_label}"
    formatted_time = event_time.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = config["MAIL_FROM"]
    message["To"] = recipient_email
    message.set_content(
        "\n".join(
            [
                f"L'utilisateur {username} s'est {action_label}.",
                f"Poste: PC {pc_id}",
                f"Heure (UTC): {formatted_time}",
                "",
                "Notification envoyée par Monitoring Magellan.",
            ]
        )
    )

    try:
        context = ssl.create_default_context()
        if config["MAIL_USE_SSL"]:
            with smtplib.SMTP_SSL(config["MAIL_HOST"], config["MAIL_PORT"],
                                   timeout=10, context=context) as server:
                _smtp_login_if_needed(server)
                server.send_message(message)
        else:
            with smtplib.SMTP(config["MAIL_HOST"], config["MAIL_PORT"], timeout=10) as server:
                server.starttls(context=context)
                _smtp_login_if_needed(server)
                server.send_message(message)
    except Exception:
        logger.error("Unable to send user activity email")


def _smtp_login_if_needed(server):
    username = current_app.config["MAIL_USERNAME"]
    password = current_app.config["MAIL_PASSWORD"]
    if username:
        server.login(username, password)


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
