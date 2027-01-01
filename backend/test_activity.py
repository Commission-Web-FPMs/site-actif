import json
import os
import unittest
from datetime import timedelta
from unittest.mock import patch

from test_support import authenticated_client, wsgi

class PCActivityTest(unittest.TestCase):
    def setUp(self):
        self.context = wsgi.app.app_context()
        self.context.push()
        wsgi.db.drop_all()
        wsgi.db.create_all()
        wsgi.app.config["PC_OFFLINE_AFTER_SECONDS"] = 120
        wsgi.app.config["PC_EVENT_RETENTION_DAYS"] = 548

    def tearDown(self):
        wsgi.db.session.remove()
        self.context.pop()

    def test_smtp_requires_one_verified_tls_transport_before_login(self):
        def send():
            wsgi._send_user_activity_email("member@example.invalid", "synthetic",
                                           "3", "login", wsgi._utcnow())

        with patch.dict(wsgi.app.config, ACTIF_VALIDATION=False, MAIL_ENABLED=True,
                        MAIL_HOST="smtp.example.invalid", MAIL_FROM="test@example.invalid",
                        MAIL_USERNAME="fixture", MAIL_PASSWORD="test",
                        MAIL_USE_TLS=False, MAIL_USE_SSL=False), \
                patch("smtplib.SMTP") as smtp, patch("smtplib.SMTP_SSL") as secure:
            send()
            wsgi.app.config.update(MAIL_USE_SSL=True, MAIL_USE_TLS=True)
            send()
            smtp.assert_not_called()
            secure.assert_not_called()
            wsgi.app.config["MAIL_USE_SSL"] = False
            server = smtp.return_value.__enter__.return_value
            server.starttls.side_effect = wsgi.smtplib.SMTPNotSupportedError("fixture")
            with self.assertLogs("wsgi", "ERROR"):
                send()
            server.login.assert_not_called()
            server.send_message.assert_not_called()
            server.starttls.side_effect = None
            send()
            self.assertTrue(server.starttls.call_args.kwargs["context"].check_hostname)
            server.send_message.assert_called_once()
            wsgi.app.config.update(MAIL_USE_TLS=False, MAIL_USE_SSL=True)
            send()
            self.assertTrue(secure.call_args.kwargs["context"].check_hostname)
            secure.return_value.__enter__.return_value.send_message.assert_called_once()

    def test_delivery_checks_current_access_without_erasing_subscriptions(self):
        admin = wsgi.User(email="alerts@example.invalid", password_hash="!",
                          role="admin", is_confirmed=True)
        wsgi.db.session.add(admin)
        wsgi.db.session.flush()
        wsgi.db.session.add(wsgi.UserActivityAlert(
            owner_user_id=admin.id, monitored_username="fixture",
        ))
        wsgi.db.session.commit()
        event = dict(username="Fixture", pc_id="3", event_type="login",
                     event_time=wsgi._utcnow())
        with patch.object(wsgi, "_mail_is_configured", return_value=True), \
                patch.object(wsgi, "_send_user_activity_email") as send:
            wsgi._dispatch_user_activity_notifications([event])
            send.assert_not_called()
            authenticated_client(admin)
            wsgi._dispatch_user_activity_notifications([event])
            send.assert_called_once_with(recipient_email=admin.email, **event)
            send.reset_mock()
            for role, confirmed in [("user", True), ("admin", False)]:
                admin.role = role
                admin.is_confirmed = confirmed
                wsgi.db.session.commit()
                wsgi._dispatch_user_activity_notifications([event])
                send.assert_not_called()
            admin.is_confirmed = True
            wsgi.db.session.commit()
            with patch.dict(wsgi.app.config, OIDC_ISSUER="https://other.invalid/"):
                wsgi._dispatch_user_activity_notifications([event])
                send.assert_not_called()
        self.assertEqual(wsgi.UserActivityAlert.query.count(), 1)

    def test_only_changes_are_logged_and_old_heartbeats_are_ignored(self):
        start = wsgi._utcnow() - timedelta(minutes=3)
        samples = [
            ("active", "alice", start),
            ("active", "Alice", start + timedelta(seconds=15)),
            ("verrouille", "alice", start - timedelta(seconds=10)),
            ("verrouille", "alice", start + timedelta(seconds=30)),
            ("offline", None, start + timedelta(seconds=45)),
        ]
        for status, username, at in samples:
            wsgi._upsert_pc_state("3", status, username, at)
            wsgi.db.session.commit()

        events = wsgi.PCActivityEvent.query.order_by(wsgi.PCActivityEvent.id).all()
        self.assertEqual([event.status for event in events], ["active", "verrouille", "offline"])
        self.assertEqual(events[-1].previous_username, "alice")
        self.assertEqual(wsgi.PCState.query.filter_by(pc_id="3").one().last_seen, start + timedelta(seconds=45))

    def test_activity_is_admin_only_and_filterable(self):
        wsgi._upsert_pc_state("3", "active", "alice", wsgi._utcnow())
        wsgi.db.session.add(wsgi.User(email="test-admin@example.invalid", password_hash="unused", role="admin", is_confirmed=True))
        wsgi.db.session.commit()

        start = (wsgi._utcnow() - timedelta(minutes=1)).isoformat() + "Z"
        end = (wsgi._utcnow() + timedelta(minutes=1)).isoformat() + "Z"
        path = f"/api/admin/pcs/sessions?start={start}&end={end}&user=alice"
        client = wsgi.app.test_client()
        self.assertEqual(client.get(path).status_code, 401)

        admin = wsgi.User.query.filter_by(email="test-admin@example.invalid").one()
        client = authenticated_client(admin)
        response = client.get(path)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json["activities"]), 1)
        self.assertEqual(response.json["activities"][0]["username"], "alice")

    def test_admin_stats_rank_users_by_total_active_time(self):
        now = wsgi._utcnow()
        wsgi.db.session.add_all([
            wsgi.User(email="test-admin@example.invalid", password_hash="unused", role="admin", is_confirmed=True),
            wsgi.PCSession(pc_id="1", username="Alice", started_at=now - timedelta(hours=3), ended_at=now - timedelta(hours=2)),
            wsgi.PCSession(pc_id="2", username="alice", started_at=now - timedelta(hours=1), ended_at=now - timedelta(minutes=30)),
            wsgi.PCSession(pc_id="3", username="bob", started_at=now - timedelta(hours=1), ended_at=None),
        ])
        wsgi.db.session.commit()

        admin = wsgi.User.query.filter_by(email="test-admin@example.invalid").one()
        client = authenticated_client(admin)
        with patch.object(wsgi, "_utcnow", return_value=now):
            response = client.get(
                "/api/admin/pcs/stats?range=week",
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual([user["username"].casefold() for user in response.json["users"]], ["alice", "bob"])
        self.assertEqual(response.json["users"][0]["total_active_seconds"], 5400)
        self.assertEqual(response.json["users"][0]["longest_session_seconds"], 3600)
        self.assertEqual(response.json["users"][0]["pc_count"], 2)
        self.assertEqual(response.json["users"][1]["total_active_seconds"], 3600)

    def test_firebase_update_is_not_marked_offline_after_one_minute(self):
        last_seen = wsgi._utcnow() - timedelta(minutes=10)
        payload = [{"id": "3", "user": "alice", "statut": "active", "lastSeen": last_seen.isoformat() + "Z"}]
        with patch.dict(wsgi.app.config, ACTIF_VALIDATION=False), patch.object(wsgi, "_fetch_firebase_pcs", return_value=payload):
            with patch.object(wsgi, "_utcnow", return_value=last_seen + timedelta(seconds=61)):
                wsgi._sync_pcs_from_firebase()
            self.assertEqual(wsgi.PCState.query.filter_by(pc_id="3").one().status, "active")

            with patch.object(wsgi, "_utcnow", return_value=last_seen + timedelta(seconds=121)):
                wsgi._sync_pcs_from_firebase()
            self.assertEqual(wsgi.PCState.query.filter_by(pc_id="3").one().status, "offline")
        self.assertEqual(wsgi.PCActivityEvent.query.count(), 2)

    def test_ingestion_retains_history_even_with_legacy_purge_switch(self):
        now = wsgi._utcnow()
        wsgi.db.session.add_all([
            wsgi.PCActivityEvent(pc_id="3", username="alice", status="active", occurred_at=now - timedelta(days=549)),
            wsgi.PCActivityEvent(pc_id="3", username="alice", status="verrouille", occurred_at=now - timedelta(days=71)),
            wsgi.PCActivityEvent(pc_id="3", username="alice", status="offline", occurred_at=now),
            wsgi.PCSession(pc_id="3", username="alice", started_at=now - timedelta(days=549, hours=1), ended_at=now - timedelta(days=549)),
            wsgi.PCSession(pc_id="3", username="alice", started_at=now - timedelta(days=71, hours=1), ended_at=now - timedelta(days=71)),
            wsgi.PCState(pc_id="3", current_user="alice", status="offline", last_seen=now - timedelta(days=71), last_event_at=now - timedelta(days=71)),
        ])
        wsgi.db.session.commit()

        with patch.dict(wsgi.app.config, ACTIF_VALIDATION=False, PC_INGEST_TOKEN="test"), \
                patch.dict(os.environ, PC_PURGE_ENABLED="true"), \
                patch.object(wsgi, "_fetch_firebase_pcs", return_value=[]):
            wsgi._sync_pcs_from_firebase()
            result = wsgi.app.test_client().post("/api/pcs/heartbeat",
                headers={"X-PC-Token": "test"}, json={"id": "4", "status": "active"})
            self.assertEqual(result.status_code, 200)
            report = wsgi.app.test_cli_runner().invoke(args=["retention-report"])
            self.assertEqual(report.exit_code, 0)
            self.assertEqual(json.loads(report.output), {
                "closed_sessions": 1, "activity_events": 1, "stale_states": 1,
            })
        self.assertEqual(wsgi.PCActivityEvent.query.count(), 3)
        self.assertEqual(wsgi.PCSession.query.count(), 2)
        self.assertEqual(wsgi.PCState.query.count(), 2)

    def test_ingest_rejects_malformed_and_future_times_and_accepts_epoch_ms(self):
        client = wsgi.app.test_client()
        now = wsgi._utcnow().replace(microsecond=0)
        with patch.dict(wsgi.app.config, ACTIF_VALIDATION=False, PC_INGEST_TOKEN="fixture"), \
                patch.object(wsgi, "_utcnow", return_value=now):
            def post(payload):
                return client.post("/api/pcs/heartbeat", json=payload,
                                   headers={"Authorization": "Bearer fixture"})
            for value in ("bad", 10 ** 40, True, [], (now + timedelta(hours=1)).isoformat()):
                self.assertEqual(post({"id": "1", "lastSeen": value}).status_code, 400)
            for sample in ([], {"id": "a" * 65}, {"id": 3, "user": {}}, {"id": "1", "status": ["active"]}):
                self.assertEqual(post(sample).status_code, 400)
            self.assertEqual(wsgi.PCState.query.count(), 0)
            self.assertEqual(post({"id": 3, "lastSeen": wsgi._to_epoch_ms(now)}).status_code, 200)
            self.assertEqual(wsgi.PCState.query.one().last_seen, now)

    def test_firebase_invalid_records_cannot_fabricate_current_activity(self):
        now = wsgi._utcnow()
        with patch.dict(wsgi.app.config, ACTIF_VALIDATION=False), \
                patch.object(wsgi, "_fetch_firebase_pcs", return_value=[
                    None, {"id": 1}, {"id": 2, "lastSeen": "wrong"},
                    {"id": 3, "lastSeen": now.isoformat() + "Z", "status": "active"},
                ]):
            wsgi._sync_pcs_from_firebase()
        self.assertEqual(wsgi.PCState.query.one().pc_id, "3")

    def test_poll_releases_the_same_connection_on_sync_error(self):
        with patch.dict(wsgi.app.config, ACTIF_VALIDATION=False, FIREBASE_SYNC_ENABLED=True), \
                patch.object(wsgi.db.engine, "connect") as connect, \
                patch.object(wsgi, "_sync_pcs_from_firebase", side_effect=ValueError) as sync:
            handle = connect.return_value.__enter__.return_value
            handle.execute.return_value.scalar.return_value = 0
            wsgi._poll_firebase()
            sync.assert_not_called()
            handle.execute.return_value.scalar.return_value = 1
            with self.assertRaises(ValueError):
                wsgi._poll_firebase()
            calls = [str(c.args[0]) for c in handle.execute.call_args_list]
            self.assertIn("GET_LOCK(", calls[-2])
            self.assertIn("RELEASE_LOCK(", calls[-1])

    def test_configured_source_is_checked_before_network_access(self):
        with patch.dict(wsgi.app.config, ACTIF_VALIDATION=False), \
                patch("public_states.read_json", return_value=[]) as fetch:
            for url in ("http://example.firebaseio.com/pcs.json", "https://example.invalid/pcs.json",
                        "https://key@example.firebaseio.com/pcs.json", "https://example.firebaseio.com:8080/a.json"):
                wsgi.app.config["FIREBASE_PCS_URL"] = url
                with self.assertLogs("wsgi", "ERROR"):
                    self.assertEqual(wsgi._fetch_firebase_pcs(), [])
            fetch.assert_not_called()
            for url in ("https://example.firebaseio.com/pcs.json",
                        "https://example.europe-west1.firebasedatabase.app/pcs.json"):
                wsgi.app.config["FIREBASE_PCS_URL"] = url
                wsgi._fetch_firebase_pcs()
                fetch.assert_called_with(url, limit=1024 * 1024, timeout=10)


if __name__ == "__main__":
    unittest.main()
