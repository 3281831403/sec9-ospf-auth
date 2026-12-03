"""Public smoke tests for OSPF cryptographic authentication."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from ospfauth import (
    adjacency_step,
    auth_digest,
    evaluate,
    normalize_key_id,
    parse_key,
    parse_packet,
    select_key,
    seq_ok,
    verify_auth,
)

SECRET = "ospf-secret-1"
KEY_TEXT = "keyid=1; algo=sha256; secret=" + SECRET + "; start=0; end=1000"
CTX = {"now": 500, "area": 0, "last_seq": 900, "window": 500,
       "state": "down", "event": "hello"}


def packet_text(area=0, keyid="1", seq=1000, rid="10.0.0.1", auth=None, tail=""):
    if auth is None:
        raw = "|".join([str(area), str(keyid), str(seq), rid]).encode("utf-8")
        auth = hmac.new(SECRET.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    body = "area=%d; keyid=%s; seq=%d; rid=%s" % (area, keyid, seq, rid)
    return body + "; auth=" + auth + tail


def test_packet_and_key_structure() -> None:
    packet = parse_packet(packet_text())
    assert (packet["area"], packet["seq"], packet["rid"]) == (0, 1000, "10.0.0.1")
    assert packet["fields"] == ("area", "auth", "keyid", "rid", "seq")
    key = parse_key(KEY_TEXT)
    assert (key["keyid"], key["algo"], key["start"], key["end"]) == (1, "sha256", 0, 1000)
    with pytest.raises(ValueError):
        parse_packet(packet_text() + "; rid=10.0.0.2")
    with pytest.raises(ValueError):
        parse_packet("area=0; keyid=1; seq=1; rid=10.0.0.1")
    with pytest.raises(ValueError):
        parse_packet(packet_text(rid="10.0.0.256"))
    with pytest.raises(ValueError):
        parse_packet(packet_text(auth="0" * 63))
    with pytest.raises(ValueError):
        parse_key(KEY_TEXT.replace("sha256", "sha1"))
    with pytest.raises(ValueError):
        parse_key(KEY_TEXT.replace(SECRET, "short"))
    with pytest.raises(ValueError):
        parse_key("keyid=1; algo=sha256; secret=" + SECRET + "; start=1000; end=1000")


def test_key_id_range_and_spelling() -> None:
    assert normalize_key_id(1) == 1
    assert normalize_key_id("255") == 255
    assert normalize_key_id(" 7 ") == 7
    for bad in (0, 256, "01", "0", "x", True, None):
        with pytest.raises(ValueError):
            normalize_key_id(bad)


def test_key_chain_selection() -> None:
    chain = (
        parse_key("keyid=1; algo=sha256; secret=" + SECRET + "; start=0; end=400"),
        parse_key("keyid=3; algo=md5; secret=" + SECRET + "; start=100; end=900"),
        parse_key("keyid=2; algo=sha256; secret=" + SECRET + "; start=100; end=900"),
    )
    assert select_key(chain, 500)["keyid"] == 3
    assert select_key(chain, 50)["keyid"] == 1
    assert select_key(chain, 950) is None
    assert select_key(chain, 900) is None
    with pytest.raises(ValueError):
        select_key(chain, True)
    with pytest.raises(ValueError):
        select_key("chain", 10)


def test_sequence_window_and_digest() -> None:
    assert seq_ok(900, 1000, 500) is True
    assert seq_ok(900, 900, 500) is False
    assert seq_ok(900, 899, 500) is False
    assert seq_ok(900, 1400, 500) is True
    assert seq_ok(900, 1401, 500) is False
    with pytest.raises(ValueError):
        seq_ok(900, 1000, 0)
    key = parse_key(KEY_TEXT)
    packet = parse_packet(packet_text())
    assert verify_auth(packet, key) is True
    assert verify_auth(dict(packet, rid="10.0.0.2"), key) is False
    assert verify_auth(packet, parse_key(KEY_TEXT.replace(SECRET, "ospf-secret-2"))) is False
    assert len(auth_digest(key, packet)) == 64


def test_adjacency_and_pipeline() -> None:
    assert adjacency_step("down", "hello") == "init"
    assert adjacency_step("init", "negotiate") == "two_way"
    assert adjacency_step("two_way", "complete") == "full"
    assert adjacency_step("init", "fail") == "failed"
    with pytest.raises(ValueError):
        adjacency_step("failed", "hello")
    out = evaluate(packet_text(), dict(CTX, chain=(parse_key(KEY_TEXT),)))
    assert out == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "keyid": 1,
        "area": 0,
        "seq": 1000,
        "digest_ok": True,
        "state": "init",
    }