import unittest
from unittest.mock import patch

from test_support import wsgi
from public_states import project


class AvailabilityTests(unittest.TestCase):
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
