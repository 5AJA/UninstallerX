"""Local-model telemetry and call-budget behaviour without loading model weights."""
import hashlib
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

from uninstallerx.discovery import Candidate, identify
from uninstallerx.model import FixedChooser, LlamaChooser, ModelError
from uninstallerx.runtime import Manifest


class _Response(io.BytesIO):
    pass


class _Opener:
    def __init__(self, response: dict | None = None, error: Exception | None = None):
        self.response = response
        self.error = error
        self.request = None
        self.timeout = None
        self.encoded = json.dumps(response).encode("utf-8") if response is not None else b""

    def open(self, request, timeout):
        self.request, self.timeout = request, timeout
        if self.error is not None:
            raise self.error
        return _Response(self.encoded)


class LlamaTelemetryTests(unittest.TestCase):
    OPTIONS = [{"id": "c1", "name": "Orbit", "publisher": "", "type": "portable"}]

    def test_usage_hashes_and_configured_output_cap(self):
        opener = _Opener({"choices": [{"message": {"content": '{"choice":"c1"}'}}],
                          "usage": {"prompt_tokens": 42, "completion_tokens": 7, "total_tokens": 49}})
        chooser = LlamaChooser(api_key="private-token", max_tokens=17)
        with patch("uninstallerx.model.LOCAL", opener):
            self.assertEqual(chooser.choose("remove Orbit", self.OPTIONS), "c1")
        request_body = opener.request.data
        self.assertEqual(json.loads(request_body)["max_tokens"], 17)
        self.assertNotIn(b"private-token", request_body)
        call = chooser.last_call
        self.assertEqual(call["prompt_sha256"], hashlib.sha256(request_body).hexdigest())
        self.assertEqual(call["response_sha256"], hashlib.sha256(opener.encoded).hexdigest())
        self.assertEqual((call["prompt_tokens"], call["completion_tokens"], call["total_tokens"]), (42, 7, 49))
        self.assertGreaterEqual(call["latency_s"], 0)
        self.assertNotIn("Orbit", str(call))

    def test_absent_or_invalid_usage_is_unknown(self):
        for usage in (None, {"prompt_tokens": True, "completion_tokens": 2, "total_tokens": 3},
                      {"prompt_tokens": 5, "completion_tokens": 2},
                      {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 1},
                      {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 8}):
            with self.subTest(usage=usage):
                payload = {"choices": [{"message": {"content": '{"choice":"none"}'}}]}
                if usage is not None:
                    payload["usage"] = usage
                chooser = LlamaChooser()
                with patch("uninstallerx.model.LOCAL", _Opener(payload)):
                    self.assertIsNone(chooser.choose("remove Orbit", self.OPTIONS))
                self.assertIsNone(chooser.last_call["prompt_tokens"])
                self.assertIsNone(chooser.last_call["completion_tokens"])
                self.assertIsNone(chooser.last_call["total_tokens"])

    def test_transport_failure_keeps_redacted_telemetry(self):
        chooser = LlamaChooser()
        with patch("uninstallerx.model.LOCAL", _Opener({"choices": [{"message": {"content": '{"choice":"none"}'}}],
                                                         "usage": {"prompt_tokens": 5, "completion_tokens": 2,
                                                                   "total_tokens": 7}})):
            chooser.choose("earlier request", self.OPTIONS)
        with patch("uninstallerx.model.LOCAL", _Opener(error=urllib.error.URLError("offline"))):
            with self.assertRaises(ModelError):
                chooser.choose("private request", self.OPTIONS)
        self.assertRegex(chooser.last_call["prompt_sha256"], r"^[0-9a-f]{64}$")
        self.assertIsNone(chooser.last_call["response_sha256"])
        self.assertIsNone(chooser.last_call["total_tokens"])
        self.assertIsNotNone(chooser.last_call["latency_s"])
        self.assertNotIn("private request", str(chooser.last_call))

    def test_manifest_exposes_model_budget_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "manifest.json"
            manifest.write_text(json.dumps({"model": {"file": "model.gguf", "sha256": "AB"},
                                            "serving": {"context_tokens": 4096, "threads": 4}}), encoding="utf-8")
            loaded = Manifest.load(manifest)
        self.assertEqual((loaded.max_tokens, loaded.max_model_seconds), (32, 600))

    def test_manifest_loads_configured_model_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "manifest.json"
            manifest.write_text(json.dumps({"model": {"file": "model.gguf", "sha256": "AB"},
                                            "serving": {"context_tokens": 4096, "threads": 4,
                                                        "max_tokens": 16, "max_model_seconds": 85}}),
                                encoding="utf-8")
            loaded = Manifest.load(manifest)
        self.assertEqual((loaded.max_tokens, loaded.max_model_seconds), (16, 85))


class ModelCallPermitTests(unittest.TestCase):
    def test_denial_after_one_page_discards_partial_pick(self):
        candidates = [Candidate(f"c{i}", "portable", f"App {i}", "", None, None, None,
                                (f"App {i}",), "none") for i in range(21)]
        chooser = FixedChooser("first")
        granted = iter((True, False))
        selected, method = identify(candidates, "unrelated request", chooser,
                                    permit_model_call=lambda: next(granted))
        self.assertEqual((selected, method), ([], "model_none"))
        self.assertEqual(chooser.calls, 1)

    def test_denied_first_call_does_not_contact_model(self):
        candidate = Candidate("c1", "portable", "Orbit", "", None, None, None, ("Orbit",), "none")
        chooser = FixedChooser("first")
        selected, method = identify([candidate], "unrelated request", chooser, permit_model_call=lambda: False)
        self.assertEqual((selected, method), ([], "model_none"))
        self.assertEqual(chooser.calls, 0)


if __name__ == "__main__":
    unittest.main()
