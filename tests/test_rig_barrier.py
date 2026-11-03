"""The rig's barrier client retries a lost reply (the coordinator's barrier is idempotent) and treats a real 'missing' as final."""
import os
import sys

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rig")
sys.path.insert(0, HERE)

import suitelib as L  # noqa: E402


class Rec:
    def __init__(self):
        self.out = []

    def rec(self, tid, res, detail=""):
        self.out.append((tid, res, detail))


def sync_with(replies, monkeypatch):
    """A Sync whose coordinator call answers from `replies` in order: an exception is a lost reply, a dict is an answer."""
    t = Rec()
    sy = L.Sync("M", "sa-a", ["sa-a", "cli1"], t)
    seq = list(replies)
    calls = []

    def fake(req, timeout=None):
        calls.append(req)
        item = seq.pop(0)
        if isinstance(item, Exception):
            raise item
        return item
    sy._call = fake
    monkeypatch.setattr(L.time, "sleep", lambda s: None)     # no waiting in the test
    return sy, t, calls


def test_lost_reply_then_release_is_ok(monkeypatch):
    sy, t, calls = sync_with([TimeoutError("reply lost"), {"ok": True, "dead": []}], monkeypatch)
    assert sy.barrier("m-exc-probe") is True
    assert len(calls) == 2 and calls[0] == calls[1]     # the same request, asked again
    assert t.out == []


def test_real_missing_is_final(monkeypatch):
    sy, t, calls = sync_with([{"ok": False, "missing": ["cli1"]}], monkeypatch)
    assert sy.barrier("m-lan") is False
    assert len(calls) == 1
    assert t.out and t.out[0][1] == "ERROR" and "missing ['cli1']" in t.out[0][2]
