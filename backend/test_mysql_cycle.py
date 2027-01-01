"""Run directly against a new, empty, local MySQL database named actif_test."""
import os
import secrets
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import inspect, text
from sqlalchemy.engine import make_url


def main():
    url = make_url(os.environ["ACTIF_TEST_MYSQL_URL"])
    socket = url.query.get("unix_socket")
    if (url.drivername != "mysql+pymysql" or url.database != "actif_test"
            or url.host not in ("127.0.0.1", "localhost")
            or set(url.query) - {"unix_socket"}
            or (socket and (not isinstance(socket, str) or not Path(socket).is_socket()))):
        raise RuntimeError("Only a local MySQL fixture is accepted")
    os.environ.update(
        DATABASE_URL=url.render_as_string(hide_password=False),
        SECRET_KEY=secrets.token_urlsafe(),
        PUBLIC_BASE_URL="https://test.example.invalid",
        ACTIF_VALIDATION="true", ACTIF_PUBLIC_LIVE="false", ACTIF_REVIEW_DATABASE="",
        MAIL_ENABLED="false", FIREBASE_SYNC_ENABLED="false",
        OIDC_CLIENT_ID="fixture", OIDC_CLIENT_SECRET=secrets.token_urlsafe(),
        OIDC_ISSUER="https://auth.example.invalid/application/o/test/",
    )
    import wsgi
    from init_validation import initialize

    with wsgi.app.app_context():
        db = wsgi.db
        if inspect(db.engine).get_table_names():
            raise RuntimeError("Provide a new, empty fixture database")
        initialize()
        assert wsgi.app.test_client().get("/api/ready").status_code == 200
        sample = {"id": "42", "status": "active", "user": "fixture",
                  "lastSeen": wsgi._utcnow().isoformat() + "Z"}
        with patch.dict(wsgi.app.config, ACTIF_VALIDATION=False, FIREBASE_SYNC_ENABLED=True), \
                patch.object(wsgi, "_fetch_firebase_pcs", return_value=[sample]) as fetch, \
                db.engine.connect() as competitor:
            acquire = text("SELECT GET_LOCK('firebase_pc_sync', 0)")
            release = text("SELECT RELEASE_LOCK('firebase_pc_sync')")
            assert competitor.execute(acquire).scalar() == 1
            try:
                wsgi._poll_firebase()
                fetch.assert_not_called()
            finally:
                assert competitor.execute(release).scalar() == 1
            wsgi._poll_firebase()
            wsgi._poll_firebase()
            assert wsgi.PCActivityEvent.query.filter_by(pc_id="42").count() == 1
            assert wsgi.PCSession.query.filter_by(pc_id="42").count() == 1
            assert competitor.execute(acquire).scalar() == 1
            assert competitor.execute(release).scalar() == 1
            fetch.side_effect = ValueError("simulated failure")
            try:
                wsgi._poll_firebase()
            except ValueError:
                pass
            else:
                raise AssertionError("Expected the simulated failure")
            assert competitor.execute(acquire).scalar() == 1
            assert competitor.execute(release).scalar() == 1
            assert not wsgi._mail_is_configured()
        print("MySQL readiness, exclusion, deduplication and failure recovery verified")


if __name__ == "__main__":
    main()
