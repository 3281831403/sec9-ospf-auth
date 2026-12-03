"""OSPF cryptographic authentication: key chain, sequence and adjacency.

A packet record carries ``area``, ``keyid``, ``seq``, ``rid`` and ``auth``.
A key record carries ``keyid``, ``algo``, ``secret`` and the half open
``start``/``end`` window.  The digest is an HMAC-SHA256 over
``area|keyid|seq|rid``.

``evaluate`` walks parse, area, keyid, key, seq, digest, state and settle.
"""

from __future__ import annotations

import hashlib
import hmac

VERSION = "1"
MAX_FIELDS = 6
ID_MIN = 1
ID_MAX = 255
MAX_SEQ = 4294967295
MAX_AREA = 4294967295
MAX_WINDOW = 65536
MIN_SECRET = 8
MAX_SECRET = 64
ALGOS = ("md5", "sha256")
STATES = ("down", "init", "two_way", "full", "failed")
EVENTS = ("hello", "negotiate", "complete", "fail")
TERMINAL = ("failed",)
_REQUIRED_PACKET = ("area", "keyid", "seq", "rid", "auth")
_REQUIRED_KEY = ("keyid", "algo", "secret", "start", "end")
_HEX = set("0123456789abcdef")
_TRANSITIONS = {
    ("down", "hello"): "init",
    ("init", "negotiate"): "two_way",
    ("two_way", "complete"): "full",
    ("init", "fail"): "failed",
    ("two_way", "fail"): "failed",
}
_NEED_STATE = {"hello": ("down",), "negotiate": ("init",),
               "complete": ("two_way",), "fail": ("init", "two_way")}
_ERROR = "invalid ospf auth record"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "keyid": None,
    "area": None,
    "seq": None,
    "digest_ok": False,
    "state": None,
}


def _fields(text):
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    if len(seen) > MAX_FIELDS:
        raise ValueError(_ERROR)
    return fields, tuple(sorted(seen))


def _ascii_digits(text):
    return bool(text) and all("0" <= char <= "9" for char in text)


def _number(text, maximum):
    if not isinstance(text, str) or not _ascii_digits(text):
        raise ValueError(_ERROR)
    if len(text) > 1 and text[0] == "0":
        raise ValueError(_ERROR)
    value = int(text)
    if not 0 <= value <= maximum:
        raise ValueError(_ERROR)
    return value


def _rid(text):
    parts = text.split(".")
    if len(parts) != 4:
        raise ValueError(_ERROR)
    for part in parts:
        if not _ascii_digits(part) or len(part) > 3 or int(part) > 255:
            raise ValueError(_ERROR)
        if len(part) > 1 and part[0] == "0":
            raise ValueError(_ERROR)
    return text


def normalize_key_id(value):
    """Return the key id as an integer inside the valid range."""
    if isinstance(value, bool):
        raise ValueError(_ERROR)
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        if not _ascii_digits(text):
            raise ValueError(_ERROR)
        if len(text) > 1 and text[0] == "0":
            raise ValueError(_ERROR)
        number = int(text)
    else:
        raise ValueError(_ERROR)
    if not ID_MIN <= number <= ID_MAX:
        raise ValueError(_ERROR)
    return number


def parse_key(text):
    """Return one key with a checked id, algorithm, secret and window."""
    fields, seen = _fields(text)
    for key in _REQUIRED_KEY:
        if key not in fields:
            raise ValueError(_ERROR)
    keyid = normalize_key_id(fields["keyid"])
    algo = fields["algo"].lower()
    if algo not in ALGOS:
        raise ValueError(_ERROR)
    secret = fields["secret"]
    if not MIN_SECRET <= len(secret) <= MAX_SECRET:
        raise ValueError(_ERROR)
    if any(char.isspace() for char in secret):
        raise ValueError(_ERROR)
    start = _number(fields["start"], MAX_SEQ)
    end = _number(fields["end"], MAX_SEQ)
    if not start < end:
        raise ValueError(_ERROR)
    return {
        "keyid": keyid,
        "algo": algo,
        "secret": secret,
        "start": start,
        "end": end,
        "fields": seen,
    }


def parse_packet(text):
    """Return one packet with checked area, sequence and router id."""
    fields, seen = _fields(text)
    for key in _REQUIRED_PACKET:
        if key not in fields:
            raise ValueError(_ERROR)
    auth = fields["auth"].lower()
    if len(auth) != 64 or not set(auth) <= _HEX:
        raise ValueError(_ERROR)
    return {
        "area": _number(fields["area"], MAX_AREA),
        "keyid": fields["keyid"],
        "seq": _number(fields["seq"], MAX_SEQ),
        "rid": _rid(fields["rid"]),
        "auth": auth,
        "fields": seen,
    }


def select_key(chain, now):
    """Return the active key with the highest id, or None."""
    if not isinstance(chain, (tuple, list)):
        raise ValueError(_ERROR)
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError(_ERROR)
    active = [key for key in chain if key["start"] <= now < key["end"]]
    if not active:
        return None
    return max(active, key=lambda key: key["keyid"])


def seq_ok(last, seq, window):
    """Return True while seq strictly advances last by at most window."""
    for value in (last, seq):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(_ERROR)
        if not 0 <= value <= MAX_SEQ:
            raise ValueError(_ERROR)
    if isinstance(window, bool) or not isinstance(window, int):
        raise ValueError(_ERROR)
    if not 1 <= window <= MAX_WINDOW:
        raise ValueError(_ERROR)
    if seq <= last or seq - last > window:
        return False
    return True


def auth_digest(key, packet):
    """Return the HMAC-SHA256 hex over area, key id, sequence and router id."""
    raw = "|".join(
        (
            str(packet["area"]),
            str(packet["keyid"]),
            str(packet["seq"]),
            str(packet["rid"]),
        )
    ).encode("utf-8")
    return hmac.new(key["secret"].encode("utf-8"), raw, hashlib.sha256).hexdigest()


def verify_auth(packet, key):
    """Return True only when the packet digest equals the computed one."""
    if not isinstance(key, dict):
        raise ValueError(_ERROR)
    given = packet["auth"].lower()
    if len(given) != 64 or not set(given) <= _HEX:
        return False
    return hmac.compare_digest(given, auth_digest(key, packet))


def adjacency_step(state, event):
    """Return the successor state; failed is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    if state not in _NEED_STATE[event]:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic authentication verdict."""
    result = dict(_EMPTY)
    try:
        packet = parse_packet(text)
        state = ctx["state"]
        event = ctx["event"]
        chain = ctx["chain"]
        now = ctx["now"]
        area = ctx["area"]
        last = ctx["last_seq"]
        window = ctx["window"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "area"
    result["reason"] = "area_mismatch"
    if packet["area"] != area:
        return result
    result["area"] = packet["area"]
    result["stage"] = "keyid"
    result["reason"] = "bad_keyid"
    try:
        keyid = normalize_key_id(packet["keyid"])
    except ValueError:
        return result
    result["keyid"] = keyid
    result["stage"] = "key"
    result["reason"] = "unknown_key"
    key = None
    stale = False
    for item in chain:
        if item["keyid"] != keyid:
            continue
        if item["start"] <= now < item["end"]:
            key = item
        else:
            stale = True
    if key is None:
        result["reason"] = "stale_key" if stale else "unknown_key"
        return result
    result["stage"] = "seq"
    result["reason"] = "replay"
    try:
        advanced = seq_ok(last, packet["seq"], window)
    except (ValueError, KeyError, TypeError):
        return result
    if not advanced:
        return result
    result["seq"] = packet["seq"]
    result["stage"] = "digest"
    result["reason"] = "unsigned"
    try:
        signed = verify_auth(packet, key)
    except (ValueError, KeyError, TypeError):
        return result
    if not signed:
        result["reason"] = "bad_digest"
        return result
    result["digest_ok"] = True
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in _NEED_STATE[event]:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = adjacency_step(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "ID_MIN",
    "ID_MAX",
    "ALGOS",
    "STATES",
    "EVENTS",
    "normalize_key_id",
    "parse_key",
    "parse_packet",
    "select_key",
    "seq_ok",
    "auth_digest",
    "verify_auth",
    "adjacency_step",
    "evaluate",
]