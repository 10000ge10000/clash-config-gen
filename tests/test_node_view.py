import copy
import unittest
from unittest.mock import patch

from ui import node_view
from ui.node_view import _merge_internal_metadata, _parse_single_node_yaml


class NodeViewEditTest(unittest.TestCase):
    def test_edit_target_follows_deletes_and_reorders(self):
        class Session(dict):
            __getattr__ = dict.__getitem__
            __setattr__ = dict.__setitem__

        state = Session(proxies_data=["A", "B", "C", "D"], editing_proxy_idx=2,
                        editing_proxy_data="C", editing_proxy_key="draft", draft="C-edited")
        with patch.object(node_view, "st") as streamlit:
            streamlit.session_state = state
            node_view._remove_proxy(1)
            self.assertEqual(1, state.editing_proxy_idx)
            for nonce, (source, target) in enumerate([(0, 2), (2, 0), (1, 2)], start=1):
                node_view._apply_reorder({"source_index": source, "target_index": target, "nonce": str(nonce)})
                self.assertEqual("C", state.proxies_data[state.editing_proxy_idx])
                self.assertEqual("C-edited", state[state.editing_proxy_key])
            node_view._remove_proxy(state.editing_proxy_idx)
            self.assertNotIn("editing_proxy_idx", state)
            self.assertNotIn("editing_proxy_key", state)
            self.assertNotIn("editing_proxy_data", state)

    def test_edit_parser_uses_shared_importer_and_preserves_extended_fields(self):
        parsed = _parse_single_node_yaml(
            """- name: edited
  type: ss
  server: edited.example.com
  port: 9443
  cipher: aes-128-gcm
  password: password
  udp: true
  x-advanced:
    nested: true
"""
        )
        self.assertEqual("edited", parsed["name"])
        self.assertEqual(9443, parsed["port"])
        self.assertEqual({"nested": True}, parsed["x-advanced"])

    def test_invalid_port_is_rejected_before_editor_state_can_change(self):
        original = {
            "name": "kept",
            "type": "ss",
            "server": "kept.example.com",
            "port": 9443,
            "cipher": "aes-128-gcm",
            "password": "password",
            "_source_id": "source-1",
        }
        before = copy.deepcopy(original)
        for value in ("true", "false", "443.0", "443.5"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    _parse_single_node_yaml(
                        f"""- name: changed
  type: ss
  server: changed.example.com
  port: {value}
  cipher: aes-128-gcm
  password: password
"""
                    )
                self.assertEqual(before, original)

    def test_editor_requires_exactly_one_node(self):
        with self.assertRaisesRegex(ValueError, "1 个节点"):
            _parse_single_node_yaml(
                """proxies:
  - name: one
    type: ss
    server: one.example.com
    port: 443
    cipher: aes-128-gcm
    password: password
  - name: two
    type: ss
    server: two.example.com
    port: 8443
    cipher: aes-128-gcm
    password: password
"""
            )

    def test_editor_restores_internal_source_metadata_after_parse(self):
        parsed = {"name": "edited", "type": "ss", "server": "edited.example.com", "port": 443}
        original = {"_source_id": "source-1", "_source_name": "Imported", "secret": "not-internal"}
        merged = _merge_internal_metadata(parsed, original)
        self.assertEqual("source-1", merged["_source_id"])
        self.assertEqual("Imported", merged["_source_name"])
        self.assertNotIn("secret", merged)
