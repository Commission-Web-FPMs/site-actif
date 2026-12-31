"""Use an independent in-memory database for each test run."""

import os
import secrets

os.environ.update(
    DATABASE_URL="sqlite://",
    PUBLIC_BASE_URL="https://actif.example.invalid",
    SECRET_KEY=secrets.token_urlsafe(),
    ACTIF_VALIDATION="true",
    OIDC_ISSUER="https://auth.example.invalid/application/o/test/",
    OIDC_CLIENT_ID="test-actif",
    OIDC_CLIENT_SECRET=secrets.token_urlsafe(),
    FIREBASE_SYNC_ENABLED="false",
)

import wsgi

if wsgi.app.config["SQLALCHEMY_DATABASE_URI"] != "sqlite://":
    raise RuntimeError("Tests require an isolated database")


def authenticated_client(user):
    identity = wsgi.OIDCIdentity(
        user_id=user.id, issuer=wsgi.app.config["OIDC_ISSUER"].encode(),
        subject=f"fixture-{user.id}".encode(),
    )
    wsgi.db.session.add(identity)
    wsgi.db.session.commit()
    client = wsgi.app.test_client()
    with client.session_transaction() as session:
        session["identity"] = identity.id
    return client
