# SPDX-License-Identifier: AGPL-3.0-only
"""YouTube transcript parsing, language selection, caption URL gate."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _support import clean_env  # noqa: E402

from websearch_mcp import _youtube_transcript as yt  # noqa: E402

VID = "dQw4w9WgXcQ"


class ExtractIdTest(unittest.TestCase):
    def test_url_forms(self):
        for url in (
            f"https://www.youtube.com/watch?v={VID}",
            f"https://youtube.com/watch?v={VID}&t=42",
            f"https://m.youtube.com/watch?v={VID}",
            f"https://music.youtube.com/watch?v={VID}",
            f"https://www.youtube-nocookie.com/embed/{VID}",
            f"https://youtu.be/{VID}",
            f"https://www.youtube.com/shorts/{VID}",
            f"https://www.youtube.com/live/{VID}",
            f"https://www.youtube.com/v/{VID}",
        ):
            self.assertEqual(yt.extract_video_id(url), VID, url)

    def test_rejected(self):
        for url in (
            f"https://example.com/watch?v={VID}",
            "https://www.youtube.com/watch?v=short",
            f"https://www.youtube.com:99999/watch?v={VID}",
            f"javascript:alert('{VID}')",
            "not a url",
        ):
            self.assertIsNone(yt.extract_video_id(url), url)


class LanguageTest(unittest.TestCase):
    def test_preferred_languages_env(self):
        with clean_env():
            self.assertEqual(yt._preferred_languages(None), ("fr", "en"))
        with clean_env(WEBSEARCH_MCP_YOUTUBE_LANG="de, es"):
            self.assertEqual(yt._preferred_languages(None), ("de", "es"))
        with clean_env(UNSLOTH_MCP_YOUTUBE_LANG="it"):
            self.assertEqual(yt._preferred_languages(None), ("it",))
        with clean_env(WEBSEARCH_MCP_YOUTUBE_LANG=""):
            self.assertEqual(yt._preferred_languages(None), ("fr", "en"))
        self.assertEqual(yt._preferred_languages(["pt-BR"]), ("pt-BR",))

    def track(self, code, kind=None):
        track = {"languageCode": code, "baseUrl": f"https://www.youtube.com/{code}"}
        if kind:
            track["kind"] = kind
        return track

    def test_human_beats_generated_preferred_beats_default(self):
        tracks = [self.track("en", "asr"), self.track("fr", "asr"), self.track("fr")]
        chosen = yt._select_track(tracks, {}, ("fr", "en"))
        self.assertEqual(chosen["languageCode"], "fr")
        self.assertNotIn("kind", chosen)

    def test_exact_locale_before_base_language(self):
        tracks = [self.track("pt-PT"), self.track("pt-BR")]
        chosen = yt._select_track(tracks, {}, ("pt-BR",))
        self.assertEqual(chosen["languageCode"], "pt-BR")

    def test_default_audio_track_fallback(self):
        tracks = [self.track("de"), self.track("ja")]
        tracklist = {
            "audioTracks": [{"defaultCaptionTrackIndex": 1}],
            "defaultAudioTrackIndex": 0,
        }
        chosen = yt._select_track(tracks, tracklist, ("fr",))
        self.assertEqual(chosen["languageCode"], "ja")


class CaptionParsingTest(unittest.TestCase):
    def test_flatten_events(self):
        events = [
            {"segs": [{"utf8": "hello "}, {"utf8": "world"}]},
            {"aAppend": 1, "segs": [{"utf8": "\n"}]},
            {"segs": [{"utf8": "  next   line "}]},
            {"nope": True},
            "garbage",
        ]
        self.assertEqual(yt._flatten_events(events), "hello world\nnext line")

    def test_caption_url_gate(self):
        for url in (
            "https://evil.example.com/timedtext",
            "http://www.youtube.com/timedtext",
            "https://www.youtube.com:8443/timedtext",
            "https://user:pass@www.youtube.com/timedtext",
        ):
            with self.assertRaises(yt.TranscriptUnavailable, msg=url):
                yt._validated_caption_url(url)
        ok = yt._caption_url("https://www.youtube.com/api/timedtext?v=x&fmt=srv3&kind=")
        self.assertIn("fmt=json3", ok)
        self.assertIn("kind=", ok)  # blank-valued params preserved

    def test_truncate_transcript(self):
        text, truncated = yt._truncate_transcript("short")
        self.assertEqual((text, truncated), ("short", False))
        long = "\n".join("line" for _ in range(40000))
        text, truncated = yt._truncate_transcript(long)
        self.assertTrue(truncated)
        self.assertLessEqual(len(text), yt._MAX_TRANSCRIPT_CHARS)


class FakeResponse:
    def __init__(self, status, payload):
        self.status_code = status
        self.is_redirect = status in (301, 302, 303, 307, 308)
        self.headers = {"location": "https://www.youtube.com/elsewhere"}
        self._body = json.dumps(payload).encode()

    async def aiter_bytes(self):
        yield self._body


class FakeStream:
    def __init__(self, response):
        self._response = response

    async def __aenter__(self):
        return self._response

    async def __aexit__(self, *exc):
        return False


def fake_client_class(player, captions, captured):
    class FakeAsyncClient:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        def stream(self, method, url, **kwargs):
            captured.setdefault("calls", []).append((method, url, kwargs))
            if "player" in url:
                return FakeStream(FakeResponse(*player))
            return FakeStream(FakeResponse(*captions))

    return FakeAsyncClient


def player_payload():
    return {
        "playabilityStatus": {"status": "OK"},
        "videoDetails": {
            "title": "Talk",
            "author": "Someone",
            "lengthSeconds": "61",
        },
        "captions": {
            "playerCaptionsTracklistRenderer": {
                "captionTracks": [
                    {
                        "languageCode": "en",
                        "kind": "asr",
                        "baseUrl": "https://www.youtube.com/api/timedtext?lang=en",
                        "name": {"simpleText": "English (auto)"},
                    },
                    {
                        "languageCode": "fr",
                        "baseUrl": "https://www.youtube.com/api/timedtext?lang=fr",
                        "name": {"simpleText": "Français"},
                    },
                ]
            }
        },
    }


CAPTIONS = {"events": [{"segs": [{"utf8": "bonjour le monde"}]}]}


class FetchTranscriptTest(unittest.TestCase):
    def fetch(self, player=(200, player_payload()), captions=(200, CAPTIONS), env=None):
        captured = {}
        with (
            clean_env(**(env or {})),
            mock.patch.object(
                yt.httpx, "AsyncClient", fake_client_class(player, captions, captured)
            ),
        ):
            result = asyncio.run(yt.fetch_transcript(VID))
        return result, captured

    def test_french_track_chosen_proxy_explicit_only(self):
        result, captured = self.fetch(
            env={"HTTPS_PROXY": "http://ambient.invalid:3128"}
        )
        self.assertEqual(result.language_code, "fr")
        self.assertFalse(result.is_generated)
        self.assertEqual(result.text, "bonjour le monde")
        self.assertEqual(result.length_seconds, 61)
        # Ambient proxy env is never inherited.
        self.assertFalse(captured["trust_env"])
        self.assertIsNone(captured["proxy"])
        # Player request carries the preferred language.
        player_call = captured["calls"][0]
        self.assertEqual(player_call[2]["json"]["context"]["client"]["hl"], "fr")

    def test_explicit_proxy_env_used(self):
        _, captured = self.fetch(env={"WEBSEARCH_MCP_PROXY": "http://proxy.local:3128"})
        self.assertEqual(captured["proxy"], "http://proxy.local:3128")

    def test_language_env_changes_selection(self):
        result, captured = self.fetch(env={"WEBSEARCH_MCP_YOUTUBE_LANG": "en"})
        self.assertEqual(result.language_code, "en")
        self.assertTrue(result.is_generated)

    def test_player_redirect_refused(self):
        with self.assertRaises(yt.TranscriptUnavailable):
            self.fetch(player=(302, {}))

    def test_unplayable_and_no_captions(self):
        payload = player_payload()
        payload["playabilityStatus"] = {"status": "LOGIN_REQUIRED", "reason": "nope"}
        with self.assertRaises(yt.TranscriptUnavailable):
            self.fetch(player=(200, payload))
        payload = player_payload()
        payload["captions"] = {}
        with self.assertRaises(yt.TranscriptUnavailable):
            self.fetch(player=(200, payload))

    def test_bad_video_id_types(self):
        for bad in ("short", None, 12345, ""):
            with self.assertRaises(yt.TranscriptUnavailable):
                asyncio.run(yt.fetch_transcript(bad))


if __name__ == "__main__":
    unittest.main()
