"""Tests for the streaming-media logic in proxymate_addon.py.

Run: python3 -I scripts/mitmproxy/test_proxymate_addon.py

mitmproxy is not needed: a stub module stands in for it, and HOME points at
an empty temporary folder so the addon does not connect to a running
Proxymate's socket.
"""
import importlib.util
import os
import re
import socket
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True   # no __pycache__ next to the addon


class _Log:
    def __init__(self):
        self.lines = []

    def info(self, m): self.lines.append(("info", m))
    def warn(self, m): self.lines.append(("warn", m))


class _Options:
    def __init__(self):
        self.ignore_hosts = []

    def update(self, **kw):
        for k, v in kw.items():
            setattr(self, k, v)


def load_addon():
    """Import the addon against a stub mitmproxy, with HOME in a temp dir."""
    ctx = types.SimpleNamespace(log=_Log(), options=_Options())
    mitmproxy = types.ModuleType("mitmproxy")
    mitmproxy.http = types.SimpleNamespace(HTTPFlow=object)
    mitmproxy.ctx = ctx
    home = tempfile.mkdtemp(prefix="proxymate-addon-test-")
    with mock.patch.dict(sys.modules, {"mitmproxy": mitmproxy}), \
         mock.patch.dict(os.environ, {"HOME": home}):
        spec = importlib.util.spec_from_file_location(
            "proxymate_addon_under_test", os.path.join(HERE, "proxymate_addon.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    return mod, ctx


ADDON, CTX = load_addon()
ct = ADDON._is_streaming_media_content_type
magic = ADDON._matches_streaming_magic


class ContentTypeTests(unittest.TestCase):
    def test_audio_video_prefixes(self):
        for v in ["audio/mpeg", "audio/mpeg; charset=utf-8", "AUDIO/MPEG", "video/mp4", "audio/mpegurl"]:
            self.assertTrue(ct(v), v)

    def test_manifest_exact_matches(self):
        for v in ["application/vnd.apple.mpegurl", "application/x-mpegurl",
                  "application/dash+xml", "application/vnd.ms-sstr+xml"]:
            self.assertTrue(ct(v), v)

    def test_non_streaming(self):
        for v in ["text/html", "application/json", "application/octet-stream", ""]:
            self.assertFalse(ct(v), v)


class MagicTests(unittest.TestCase):
    def test_legitimate_formats(self):
        z = bytes(12)
        cases = [
            (b"ID3\x04\x00\x00\x00\x00" + bytes(8), "audio/mpeg"),
            (b"\xff\xfb\x90\x64" + z, "audio/mpeg"),
            (b"OggS" + z, "audio/ogg"),
            (b"OggS" + z, "audio/opus"),
            (b"fLaC" + z, "audio/flac"),
            (b"RIFF\x00\x00\x00\x00WAVE" + bytes(4), "audio/wav"),
            (b"\x00\x00\x00\x20ftypmp42" + bytes(4), "video/mp4"),
            (b"\x00\x00\x00\x20ftypmp42" + bytes(4), "audio/mp4"),
            (b"\x1a\x45\xdf\xa3" + z, "video/webm"),
            (b"\x47" + bytes(15), "video/mp2t"),
            (b"#EXTM3U\n#EXT-X-VERSION:3", "application/vnd.apple.mpegurl"),
            (b"#EXTM3U\n#EXT-X-VERSION:3", "application/x-mpegurl"),
            (b"#EXTM3U\n#EXT-X-VERSION:3", "audio/mpegurl"),
            (b'<?xml version="1.0"?><MPD></MPD>', "application/dash+xml"),
            (b'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011">', "application/dash+xml"),
            (b"\x00\xff\xaa\xbb" + z, "audio/3gpp2"),   # no table entry, not HTML/JSON/gzip
        ]
        for data, t in cases:
            self.assertTrue(magic(data, t), f"{t}: {data[:8]!r}")
        for sync in (0xF0, 0xF1, 0xF8, 0xF9):
            self.assertTrue(magic(bytes([0xFF, sync, 0x50, 0x80]) + z, "audio/aac"), hex(sync))

    def test_spoofing_and_evasion_rejected(self):
        html = b"<!DOCTYPE html><html><body>pwned</body></html>"
        gz = b"\x1f\x8b\x08\x00" + bytes(12)
        cases = [
            (html, "audio/mpeg"), (html, "video/mp4"), (html, "audio/aac"),
            (b'{"exfil":"data"}', "audio/mpeg"),
            (b"[1,2,3,4]", "audio/mpeg"),
            (gz, "audio/mpeg"), (gz, "video/mp4"),
            (b"random text not a manifest", "application/vnd.apple.mpegurl"),
            (b"{}", "application/vnd.apple.mpegurl"),
            (b"", "audio/mpeg"),
            (b"ID", "audio/mpeg"),                       # truncated "ID3"
            (b"<script>alert(1)</script>", "audio/3gpp2"),
        ]
        for data, t in cases:
            self.assertFalse(magic(data, t), f"{t}: {data[:16]!r}")


class ThresholdTests(unittest.TestCase):
    """The sliding-window state machine that adds a host to ignore_hosts."""

    def setUp(self):
        self.addon = ADDON.ProxymateAddon()
        CTX.options.ignore_hosts = []
        self.now = 1000.0
        p = mock.patch.object(ADDON.time, "monotonic", lambda: self.now)
        p.start()
        self.addCleanup(p.stop)

    def record(self, host):
        self.addon._record_streaming_response(host, "audio/mpeg")

    def excluded(self, host):
        # mitmproxy matches ignore_hosts against "host:port".
        return any(re.match(p, f"{host.lower()}:443") for p in CTX.options.ignore_hosts)

    def test_first_response_is_only_a_candidate(self):
        self.record("radio.example")
        self.assertFalse(self.excluded("radio.example"))

    def test_two_responses_within_window_exclude_the_host(self):
        self.record("radio.example")
        self.now += 30
        self.record("radio.example")
        self.assertTrue(self.excluded("radio.example"))
        self.assertEqual(CTX.options.ignore_hosts, [r"^radio\.example:\d+$"])

    def test_responses_further_apart_than_the_window_do_not(self):
        self.record("radio.example")
        self.now += ADDON.STREAMING_WINDOW_SEC + 1
        self.record("radio.example")
        self.assertFalse(self.excluded("radio.example"))

    def test_excluded_host_is_added_once(self):
        for _ in range(4):
            self.record("radio.example")
        self.assertEqual(CTX.options.ignore_hosts, [r"^radio\.example:\d+$"])

    def test_host_case_does_not_matter(self):
        self.record("Radio.Example")
        self.record("radio.example")
        self.assertTrue(self.excluded("radio.example"))

    def test_excluded_hosts_are_capped(self):
        for i in range(ADDON.STREAMING_HOSTS_CAP + 5):
            self.record(f"h{i}.example")
            self.record(f"h{i}.example")
        self.assertEqual(len(self.addon._streaming_hosts), ADDON.STREAMING_HOSTS_CAP)
        self.assertNotIn("h0.example", self.addon._streaming_hosts)


class IgnoreHostsPatternTests(unittest.TestCase):
    """The pattern must match what mitmproxy compares: "host:port"."""

    def setUp(self):
        self.addon = ADDON.ProxymateAddon()
        CTX.options.ignore_hosts = []

    def test_pattern_matches_host_and_port_only(self):
        self.addon._record_streaming_response("radio.example", "audio/mpeg")
        self.addon._record_streaming_response("radio.example", "audio/mpeg")
        [p] = CTX.options.ignore_hosts
        self.assertTrue(re.match(p, "radio.example:443"))
        self.assertTrue(re.match(p, "radio.example:8443"))
        for other in ["radioXexample:443", "radio.example.evil.com:443", "eviltradio.example:443"]:
            self.assertFalse(re.match(p, other), other)


class SocketReconnectTests(unittest.TestCase):
    """The addon may start before Proxymate's socket exists."""

    def setUp(self):
        self.now = 1000.0
        p = mock.patch.object(ADDON.time, "monotonic", lambda: self.now)
        p.start()
        self.addCleanup(p.stop)
        self.addon = ADDON.ProxymateAddon()
        self.assertIsNone(self.addon.sock, "no socket at start")

    def listen(self):
        os.makedirs(os.path.dirname(ADDON.SOCKET_PATH), exist_ok=True)
        if os.path.exists(ADDON.SOCKET_PATH):
            os.remove(ADDON.SOCKET_PATH)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(ADDON.SOCKET_PATH)
        srv.listen(1)
        srv.settimeout(2)
        self.addCleanup(lambda: (srv.close(), os.path.exists(ADDON.SOCKET_PATH) and os.remove(ADDON.SOCKET_PATH)))
        return srv

    def test_connects_once_the_socket_appears(self):
        srv = self.listen()
        self.now += ADDON.RECONNECT_INTERVAL_SEC + 1
        self.addon._send({"type": "log", "level": "info", "message": "hello"})
        conn, _ = srv.accept()
        self.addCleanup(conn.close)
        self.assertIn(b'"hello"', conn.recv(4096))

    def test_does_not_retry_on_every_event(self):
        self.listen()
        self.now += 1
        self.addon._send({"type": "log", "level": "info", "message": "too soon"})
        self.assertIsNone(self.addon.sock)


if __name__ == "__main__":
    unittest.main(verbosity=2)