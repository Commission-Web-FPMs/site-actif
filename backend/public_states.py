"""Public PC availability during the move. No browser credentials or user fields."""
import threading
import time

import requests

SOURCE = "https://actif.magellan.fpms.ac.be/api/pcs"
LOCK = threading.Lock()
CACHE = (0, [])
STATES = {"active", "actif", "verrouille", "verrouillé", "locked", "offline", "off", "inactif", "unknown"}


def project(data):
    items = data.get("pcs") if isinstance(data, dict) else None
    if not isinstance(items, list) or not 1 <= len(items) <= 256:
        raise ValueError("Unexpected inventory")
    positions = {}
    for row in items:
        if not isinstance(row, dict):
            raise ValueError("Invalid row")
        key = str(row.get("id", ""))
        status = row.get("statut")
        seen = row.get("lastSeen")
        if not (key.isascii() and key.isdecimal() and len(key) <= 5 and key not in positions
                and isinstance(status, str) and status.lower() in STATES
                and type(seen) is int and 0 <= seen <= 9999999999999):
            raise ValueError("Invalid public state")
        positions[key] = {"id": key, "statut": status.lower(), "lastSeen": seen, "user": "---"}
    return list(positions.values())


def current():
    global CACHE
    with LOCK:
        expires, states = CACHE
        if expires > time.monotonic():
            return states
        # The source is fixed. Never forward a cookie, token or redirect.
        with requests.Session() as session:
            session.trust_env = False
            result = session.get(SOURCE, timeout=(2, 3), allow_redirects=False)
            if result.status_code != 200 or len(result.content) > 65536:
                raise ValueError("Upstream unavailable")
            states = project(result.json())
        CACHE = (time.monotonic() + 10, states)
        return states
