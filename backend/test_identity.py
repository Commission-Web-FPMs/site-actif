import base64
import hashlib
import json
import secrets
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from joserfc import jwt
from joserfc.jwk import RSAKey
from requests import Response

from test_support import authenticated_client, wsgi
from identities import new_member, reconcile
from init_validation import initialize

app, db = wsgi.app, wsgi.db
ISSUER = app.config["OIDC_ISSUER"]
SITE = app.config["PUBLIC_BASE_URL"]
SECRET = RSAKey.generate_key(auto_kid=True)


class SSOTest(unittest.TestCase):
    def setUp(self):
        self.ctx = app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.addCleanup(db.session.remove)
        db.session.execute(wsgi.text("DROP TABLE IF EXISTS actif_validation"))
        db.drop_all()
        self.client = app.test_client()
        self.assertEqual(self.client.get("/api/ready").status_code, 503)
        self.assertEqual(initialize(), "validation database initialized")
        self.assertEqual(initialize(), "already initialized")
        self.assertEqual(self.client.get("/api/ready").status_code, 200)
        self.user = wsgi.User.query.filter_by(role="user").one()
        self.admin = wsgi.User.query.filter_by(role="admin").one()
        self.record = dict(user_id=self.user.id, issuer=ISSUER, sub="test-subject")

    def test_new_member_requires_review_and_cannot_merge_or_grant_admin(self):
        member = dict(issuer=ISSUER, sub="new-member", email="new@example.invalid")
        self.assertEqual(new_member(member), ({"candidate": 1}, False))
        with self.assertRaises(ValueError):
            new_member(member, apply=True)
        with self.assertRaises(ValueError):
            new_member(dict(member, role="admin"), apply=True)
        with self.assertRaises(ValueError):
            new_member(dict(member, issuer="https://other.invalid/"))
        with self.assertRaises(ValueError):
            new_member(dict(member, email="name@example.invalid\r\nBcc: other@example.invalid"))
        self.assertEqual(wsgi.User.query.count(), 2)
        with patch.dict(app.config, ACTIF_VALIDATION=False):
            self.assertTrue(new_member(dict(member, email=self.user.email.upper()), apply=True)[1])
            self.assertEqual(new_member(member, apply=True), ({"created": 1}, False))
            self.assertEqual(new_member(member, apply=True), ({"unchanged": 1}, False))
            self.assertTrue(new_member(dict(member, email="changed@example.invalid"), apply=True)[1])
            self.assertTrue(new_member(dict(member, sub="someone-else"), apply=True)[1])
        self.assertEqual(wsgi.User.query.count(), 3)
        profile = wsgi.User.query.filter_by(email=member["email"]).one()
        self.assertEqual((profile.role, profile.password_hash), ("user", "!"))
        self.assertEqual(wsgi.OIDCIdentity.query.one().user_id, profile.id)

    def test_import_requires_confirmation_and_preserves_history(self):
        stats, blocked = reconcile([self.record])
        self.assertFalse(blocked)
        self.assertEqual(stats["candidate"], 1)
        self.assertEqual(wsgi.OIDCIdentity.query.count(), 0)
        admin = dict(self.record, user_id=self.admin.id, sub="different")
        stats, blocked = reconcile([self.record, admin], apply=True)
        self.assertTrue(blocked)
        self.assertEqual(stats["manual_review"], 1)
        self.assertEqual(wsgi.OIDCIdentity.query.count(), 0)
        stats, blocked = reconcile([self.record, self.record], apply=True)
        self.assertTrue(blocked)
        self.assertEqual(stats["duplicate"], 1)
        stats, blocked = reconcile([self.record], apply=True)
        self.assertFalse(blocked)
        self.assertEqual(stats["applied"], 1)
        stats, blocked = reconcile([self.record], apply=True)
        self.assertEqual(stats["unchanged"], 1)
        stats, blocked = reconcile([dict(admin, sub=self.record["sub"])], apply=True)
        self.assertEqual(stats["conflict"], 1)
        self.assertTrue(blocked)
        self.assertEqual(wsgi.PCSession.query.count(), 2)
        self.assertEqual(self.user.role, "user")
        self.assertEqual(self.admin.role, "admin")
        self.user.is_confirmed = False
        db.session.commit()
        self.assertEqual(self.client.get("/api/me").status_code, 401)

    def simulate(self, request, **kwargs):
        now = int(time.time())
        if request.url == ISSUER + ".well-known/openid-configuration":
            data = {
                "issuer": ISSUER, "authorization_endpoint": ISSUER + "authorize",
                "token_endpoint": ISSUER + "token", "jwks_uri": ISSUER + "jwks",
                "id_token_signing_alg_values_supported": ["RS256"],
            }
        elif request.url == ISSUER + "jwks":
            data = {"keys": [SECRET.as_dict(private=False)]}
        elif request.url == ISSUER + "token":
            params = parse_qs(request.body)
            self.assertEqual(params["redirect_uri"], [SITE + "/api/auth/oidc/callback"])
            digest = hashlib.sha256(params["code_verifier"][0].encode()).digest()
            self.assertEqual(base64.urlsafe_b64encode(digest).decode().rstrip("="), self.challenge)
            data = {"access_token": secrets.token_urlsafe(), "token_type": "Bearer", "expires_in": 300}
            claims = {
                "iss": ISSUER, "aud": "test-actif", "sub": "test-subject",
                "iat": now, "exp": now + 300, "nonce": self.nonce,
                "email": self.admin.email, "groups": ["admin"], **self.overrides,
            }
            data["id_token"] = jwt.encode({"alg": "RS256"}, claims, SECRET)
        else:
            self.fail("Unexpected external request")
        result = Response()
        result.status_code = 200
        result._content = json.dumps(data).encode()
        result.headers["Content-Type"] = "application/json"
        return result

    def authenticate(self, **overrides):
        self.overrides = overrides
        with patch("requests.sessions.Session.send", side_effect=self.simulate):
            login = self.client.get("/api/auth/oidc/login", base_url=SITE)
            self.assertEqual(login.status_code, 302)
            params = parse_qs(urlsplit(login.location).query)
            self.assertEqual(params["code_challenge_method"], ["S256"])
            self.assertEqual(params["scope"], ["openid email profile"])
            self.challenge = params["code_challenge"][0]
            self.nonce = params["nonce"][0]
            return self.client.get("/api/auth/oidc/callback", base_url=SITE, query_string={
                "code": "authorized", "state": params["state"][0],
            })

    def test_signed_flow_and_local_permissions(self):
        self.assertEqual(self.authenticate().location, "/login/?error=access")
        self.assertEqual(wsgi.User.query.count(), 2)
        reconcile([self.record], apply=True)
        self.assertEqual(self.authenticate(sub="TEST-SUBJECT").location, "/login/?error=access")
        response = self.authenticate()
        self.assertEqual(response.location, "/")
        for flag in ("Secure", "HttpOnly", "SameSite=Lax", "Path=/"):
            self.assertIn(flag, response.headers["Set-Cookie"])
        self.assertEqual(self.client.get("/api/me", base_url=SITE).json["role"], "user")
        self.assertEqual(self.client.get("/api/admin/pcs/stats", base_url=SITE).status_code, 403)
        self.assertTrue(all(pc["user"] == "---" for pc in self.client.get("/api/pcs", base_url=SITE).json["pcs"]))
        self.user.is_confirmed = False
        db.session.commit()
        self.assertEqual(self.client.get("/api/me", base_url=SITE).status_code, 401)
        self.assertEqual(self.authenticate().location, "/login/?error=access")

    def test_invalid_claims_and_missing_state(self):
        reconcile([self.record], apply=True)
        for override in (dict(iss="https://other.invalid/"), dict(nonce="wrong"), dict(aud="other"), dict(exp=1)):
            self.assertEqual(self.authenticate(**override).location, "/login/?error=authentication")
        response = self.client.get("/api/auth/oidc/callback?code=x&state=y", base_url=SITE)
        self.assertEqual(response.location, "/login/?error=authentication")
        self.assertEqual(self.client.get("/api/me", base_url=SITE).status_code, 401)

    def test_read_only_and_logout(self):
        client = authenticated_client(self.admin)
        self.assertEqual(client.get("/api/admin/pcs/stats").status_code, 200)
        self.assertEqual(client.put("/api/alerts/user-activity", headers={"Origin": SITE}, json={"usernames": []}).status_code, 403)
        self.assertEqual(client.post("/api/pcs/heartbeat", json={}).status_code, 403)
        self.assertEqual(client.post("/api/auth/login").status_code, 403)
        self.assertEqual(client.post("/api/auth/logout", headers={"Origin": "https://other.invalid"}).status_code, 403)
        self.assertEqual(client.post("/api/auth/logout", headers={"Origin": SITE}).status_code, 200)
        self.assertEqual(client.get("/api/me").status_code, 401)
        with patch("public_states.read_json") as fetch, patch("smtplib.SMTP") as send:
            wsgi._sync_pcs_from_firebase()
            wsgi._send_user_activity_email("test@example.invalid", "demo", "DEMO-1", "login", wsgi._utcnow())
            fetch.assert_not_called()
            send.assert_not_called()

    def test_seed_rejects_source(self):
        db.session.execute(wsgi.text("DROP TABLE actif_validation"))
        db.session.commit()
        with self.assertRaises(RuntimeError):
            initialize()
        self.assertEqual(wsgi.User.query.count(), 2)
        self.assertEqual(self.client.get("/api/ready").status_code, 503)
