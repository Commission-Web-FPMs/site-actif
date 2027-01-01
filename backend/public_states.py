"""Bounded upstream reads and anonymised availability during the move."""
import json
import threading
import time

import requests

SOURCE = "https://actif.magellan.fpms.ac.be/api/pcs"
LOCK = threading.Lock()
CACHE = (0, [])
STATES = {"active", "actif", "verrouille", "verrouillé", "locked", "offline", "off", "inactif", "unknown"}


def read_json(url, *, limit, timeout):
    # Callers restrict the origin. Do not send browser cookies, use .netrc,
    # follow a redirect, or buffer unbounded data from an upstream service.
    with requests.Session() as session:
        session.trust_env = False
        with session.get(url, timeout=(2, timeout), allow_redirects=False, stream=True) as result:
            if result.status_code != 200:
                raise ValueError("Upstream unavailable")
            body = bytearray()
            for block in result.iter_content(chunk_size=8192):
                if len(body) + len(block) > limit:
                    raise ValueError("Upstream response too large")
                body.extend(block)
    try:
        return json.loads(body.decode("utf-8"))
    except RecursionError:
        raise ValueError("Upstream response too deeply nested") from None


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
        states = project(read_json(SOURCE, limit=65536, timeout=3))
        CACHE = (time.monotonic() + 10, states)
        return states
