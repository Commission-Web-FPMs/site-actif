import unittest
from unittest.mock import patch

from test_support import wsgi
from public_states import SOURCE, project, read_json


class AvailabilityTests(unittest.TestCase):
    def test_bounded_stream_and_no_redirects(self):
        with patch("public_states.requests.Session") as factory:
            session = factory.return_value.__enter__.return_value
            response = session.get.return_value.__enter__.return_value
            response.status_code = 302
            with self.assertRaises(ValueError):
                read_json(SOURCE, limit=2, timeout=1)
            response.iter_content.assert_not_called()
            response.status_code = 200
            response.iter_content.return_value = [b"[", b"]"]
            self.assertEqual(read_json(SOURCE, limit=2, timeout=1), [])
            self.assertFalse(session.trust_env)
            session.get.assert_called_with(SOURCE, timeout=(2, 1), allow_redirects=False, stream=True)
            with self.assertRaises(ValueError):
                read_json(SOURCE, limit=1, timeout=1)

    def test_project_ignores_all_person_fields(self):
        row = dict(id="1", statut="active", lastSeen=1770000000000, user="example", extra="redacted")
        self.assertEqual(project({"pcs": [row]}), [dict(id="1", statut="active", lastSeen=row["lastSeen"], user="---")])
        for rows in ([], [row, row], [dict(row, id="invalid")], [dict(row, statut="unexpected")],
                     [dict(row, lastSeen="not a date")], [None]):
            with self.assertRaises(ValueError):
                project({"pcs": rows})

    def test_no_fictitious_fallback(self):
        with patch.dict(wsgi.app.config, ACTIF_PUBLIC_LIVE=True), patch("public_states.current", side_effect=ValueError):
            result = wsgi.app.test_client().get("/api/pcs")
            self.assertEqual(result.status_code, 503)
            self.assertEqual(result.json["pcs"], [])
