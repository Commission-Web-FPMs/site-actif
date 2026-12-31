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

    def test_old_activity_is_purged(self):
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

        with patch.dict(wsgi.app.config, ACTIF_VALIDATION=False), patch.dict(os.environ, PC_PURGE_ENABLED="true"):
            wsgi._purge_old_pc_data()
        self.assertEqual([event.status for event in wsgi.PCActivityEvent.query.order_by(wsgi.PCActivityEvent.id).all()], ["verrouille", "offline"])
        self.assertEqual(wsgi.PCSession.query.count(), 1)
        self.assertEqual(wsgi.PCState.query.count(), 0)


if __name__ == "__main__":
    unittest.main()
