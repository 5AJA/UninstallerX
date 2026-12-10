"""Residual-investigator protocol checks without running or downloading model weights."""
import io
import json
import unittest
from unittest.mock import patch

from uninstallerx.model import LlamaChooser, ModelError


class _Server:
    def __init__(self, content, finish_reason="stop"):
        self.content = content
        self.finish_reason = finish_reason
        self.request = None

    def open(self, request, timeout):
        self.request = request
        payload = {"choices": [{"message": {"content": self.content},
                                "finish_reason": self.finish_reason}],
                   "usage": {"prompt_tokens": 4, "completion_tokens": 3, "total_tokens": 7}}
        return io.BytesIO(json.dumps(payload).encode("utf-8"))


class InvestigatorProtocolTests(unittest.TestCase):
    def setUp(self):
        self.chooser = LlamaChooser(api_key="secret")

    def call(self, content, operation="read", *, finish_reason="stop"):
        server = _Server(content, finish_reason)
        with patch("uninstallerx.model.LOCAL", server):
            result = self.chooser.investigate_step(
                "Assess observed candidates", {"observations": [{"id": "R1", "text": "untrusted text"}]},
                read_ids=["A1", "A2"], candidate_ids=["R1", "R2"], evidence_ids=["E1", "E2"],
                operation=operation)
        return result, json.loads(server.request.data)

    def test_read_and_search_use_offered_actions_and_small_token_budget(self):
        value, body = self.call('{"type":"read","action_id":"A2"}')
        self.assertEqual(value, {"type": "read", "action_id": "A2"})
        self.assertEqual(body["max_tokens"], 64)
        self.assertNotIn(b"secret", json.dumps(body).encode())
        self.assertEqual(self.chooser.last_call["total_tokens"], 7)
        value, body = self.call('{"type":"search","query":"OrbitDB"}')
        self.assertEqual(value, {"type": "search", "query": "OrbitDB"})
        self.assertEqual(body["max_tokens"], 64)

    def test_search_schema_without_read_actions_has_no_empty_enum(self):
        server = _Server('{"type":"search","query":"Orbit Studio"}')
        with patch("uninstallerx.model.LOCAL", server):
            result = self.chooser.investigate_step(
                "Find evidence", {}, read_ids=[], candidate_ids=[], evidence_ids=[], operation="read")
        self.assertEqual(result["type"], "search")
        schema = json.loads(server.request.data)["response_format"]["schema"]
        self.assertEqual(schema["properties"]["type"]["enum"], ["search"])
        self.assertNotIn("action_id", schema["properties"])

    def test_ask_user_and_finish_have_independent_budgets(self):
        value, body = self.call('{"type":"ask_user","candidate_id":"R2","question":"Is this your app?"}',
                                "ask_user")
        self.assertEqual(value["candidate_id"], "R2")
        self.assertEqual(body["max_tokens"], 128)
        value, body = self.call('{"type":"finish","selected":[{"id":"R1","evidence_ids":["E1"],'
                                '"reason":"Its configuration names the app."}],"uncertain_ids":["R2"]}',
                                "finish")
        self.assertEqual(value["selected"][0]["id"], "R1")
        self.assertEqual(body["max_tokens"], 512)

    def test_read_rejects_unknown_id_path_query_controls_and_extra_keys(self):
        bad = ['{"type":"read","action_id":"C:\\\\Windows"}',
               '{"type":"read","action_id":"A3"}',
               '{"type":"read","action_id":"A1","path":"C:/Windows"}',
               '{"type":"search","query":"x\\ny"}',
               '{"type":"search","query":"' + 'a' * 65 + '"}']
        for response in bad:
            with self.subTest(response=response), self.assertRaises(ModelError):
                self.call(response)

    def test_finish_rejects_unknown_duplicate_or_unproven_candidates(self):
        items = [
            '{"id":"R3","evidence_ids":["E1"],"reason":"x"}',
            '{"id":"R1","evidence_ids":["E3"],"reason":"x"}',
            '{"id":"R1","evidence_ids":["E1","E1"],"reason":"x"}',
            '{"id":"R1","evidence_ids":["E1"],"reason":"x","path":"C:/x"}',
            '{"id":"R1","evidence_ids":["E1"],"reason":"' + 'x' * 201 + '"}',
        ]
        for item in items:
            with self.subTest(item=item), self.assertRaises(ModelError):
                self.call('{"type":"finish","selected":[' + item + '],"uncertain_ids":[]}', "finish")
        for selected, uncertain in (
                ('{"id":"R1","evidence_ids":["E1"],"reason":"x"},'
                 '{"id":"R1","evidence_ids":["E2"],"reason":"y"}', ""),
                ('{"id":"R1","evidence_ids":["E1"],"reason":"x"}', '"R1"'),
                ('', '"R2","R2"'),
                ('', '"R3"')):
            with self.assertRaises(ModelError):
                self.call('{"type":"finish","selected":[' + selected + '],"uncertain_ids":[' + uncertain + ']}',
                          "finish")

    def test_unproven_selection_is_demoted_without_losing_proven_one(self):
        response = ('{"type":"finish","selected":['
                    '{"id":"R1","evidence_ids":["E1"],"reason":"owned"},'
                    '{"id":"R2","evidence_ids":[],"reason":"not owned"}],"uncertain_ids":[]}')
        value, _body = self.call(response, "finish")
        self.assertEqual([x["id"] for x in value["selected"]], ["R1"])
        self.assertEqual(value["uncertain_ids"], ["R2"])

    def test_bad_server_reply_fails_closed(self):
        with self.assertRaisesRegex(ModelError, "truncated"):
            self.call('{"type":"read","action_id":"A1"}', finish_reason="length")
        for response in ('{"type":"read","action_id":"A1","action_id":"A2"}',
                         '{"type":"read","action_id":', '[]',
                         '{"type":"ask_user","candidate_id":"R1","question":"x","extra":0}'):
            with self.subTest(response=response), self.assertRaises(ModelError):
                self.call(response, "ask_user" if "ask_user" in response else "read")

    def test_api_rejects_non_synthetic_offered_ids_and_large_prompts(self):
        with self.assertRaises(ValueError):
            self.chooser.investigate_step("x", {}, read_ids=[r"C:\Windows"], candidate_ids=[], evidence_ids=[],
                                          operation="read")
        server = _Server('{"type":"read","action_id":"A1"}')
        with patch("uninstallerx.model.LOCAL", server), self.assertRaisesRegex(ModelError, "prompt exceeds"):
            self.chooser.investigate_step("x", {"blob": "x" * 40000}, read_ids=["A1"], candidate_ids=[],
                                          evidence_ids=[], operation="read")
        self.assertIsNone(server.request)


if __name__ == "__main__":
    unittest.main()
