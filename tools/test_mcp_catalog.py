#!/usr/bin/env python3
"""Offline MCP regression tests. Run with --update-cache to sync the Kotlin catalog."""
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

import atrace_mcp as mcp

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "app/src/main/java/com/Alive/Trace/overlay/McpTools.kt"
CACHE = ROOT / "tools/mcp_tools_cache.json"
STRING = r'"(?:[^"\\]|\\.)*"'


def kotlin_catalog():
    """Read the declarative catalog only; fail closed if its builder shape changes."""
    source = SOURCE.read_text(encoding="utf-8")
    catalog = source.split("private fun buildCatalogJson(): String {", 1)[1].split(
        "return arr.toString()", 1)[0]
    tools = []
    for block in catalog.split("arr.put(")[1:]:
        name = re.search(r'\.put\("name",\s*("[^"]+")\)', block)
        description = block.split('.put("description",', 1)[1].split('.put("inputSchema",', 1)[0]
        schema = block.split('.put("inputSchema", schema(', 1)[1]
        props, required = schema.split("required =", 1)
        properties = dict(re.findall(r'"([^"]+)"\s+to\s+"([^"]+)"', props))
        required = required.split(")", 1)[0]
        tools.append({
            "name": json.loads(name[1]),
            "description": "".join(json.loads(s) for s in re.findall(STRING, description)),
            "inputSchema": {
                "type": "object",
                "properties": {k: {"type": v} for k, v in properties.items()},
                "required": re.findall(r'"([^"]+)"', required),
            },
        })
    return mcp.McpServer._validate_catalog(tools)


class CatalogTests(unittest.TestCase):
    def test_cache_exactly_matches_phone_catalog(self):
        self.assertEqual(kotlin_catalog(), json.loads(CACHE.read_text(encoding="utf-8-sig")))

    def test_catalog_matches_dispatch(self):
        source = SOURCE.read_text(encoding="utf-8")
        # Top-level cases include search/injection/breakpoint sections.
        dispatch = source.split("when (name) {", 1)[1].split("catch (", 1)[0]
        names = set(re.findall(r'^                "([a-z_0-9]+)" ->', dispatch, re.M))
        self.assertEqual({t["name"] for t in kotlin_catalog()}, names)

    def test_dedicated_operations_use_typed_shared_actions(self):
        source = SOURCE.read_text(encoding="utf-8")
        for action in ("il2cpp", "kill", "artHook", "artUnhook", "artHooks", "agentLogs",
                       "getAutorun", "setAutorun", "injectPid", "launchAndInject"):
            self.assertIn("DebugActions." + action + "(", source)
        actions = (SOURCE.parent / "DebugActions.kt").read_text(encoding="utf-8")
        self.assertNotIn("JSONObject", actions)
        self.assertNotIn("McpTools.", actions)
        self.assertIn("if (!result.first) return result", actions)
        self.assertIn("connectedPid != targetPid", actions)
        self.assertIn("script.toByteArray(Charsets.UTF_8).size", actions)
        self.assertEqual(1, actions.count("AdbBridge.runLuaForTools(script) }.getOrElse"))
        flow = (SOURCE.parent / "InjectFlow.kt").read_text(encoding="utf-8")
        self.assertNotIn("McpTools.", flow)
        self.assertIn("InjectionActions.injectByPid", flow)

    def test_bp_filter_uses_acknowledged_shared_native_operations(self):
        source = SOURCE.read_text(encoding="utf-8")
        section = source.split('"bp_set" -> {', 1)[1].split('"bp_clear" ->', 1)[0]
        self.assertIn("NativeBridge.bpCondition", section)
        self.assertIn("NativeBridge.bpSetChecked", section)
        self.assertIn("NativeBridge.bpConfig", section)
        self.assertNotIn("NativeBridge.bpSet(", section)
        tool = next(t for t in kotlin_catalog() if t["name"] == "bp_set")
        self.assertIn("condition", tool["inputSchema"]["properties"])

    def test_local_mode_never_uses_phone_cache(self):
        srv = mcp.McpServer("local", 1, None)
        with patch.object(srv, "_load_cache", side_effect=AssertionError("unexpected cache")):
            self.assertEqual(mcp.LOCAL_TOOLS, srv.list_tools())
        self.assertIn("mode=local", srv.call_tool("local_info", {}))
        self.assertTrue(srv.call_tool("run_lua", {}).startswith("ERR"))

    def test_auto_retries_and_closes_failed_connection(self):
        srv = mcp.McpServer("auto", 1, None)
        from unittest.mock import MagicMock
        failed, healthy = MagicMock(), MagicMock()
        failed.cmd.side_effect = OSError("disconnected")
        with patch.object(mcp, "PhoneBridge", side_effect=[failed, healthy]):
            self.assertIsNone(srv.ensure_bridge())
            self.assertEqual("auto", srv.mode)
            failed.close.assert_called_once()
            self.assertIs(healthy, srv.ensure_bridge())

    def test_invalid_catalog_does_not_overwrite_cache(self):
        from unittest.mock import MagicMock
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache.json"
            original = json.dumps(kotlin_catalog(), ensure_ascii=False)
            cache.write_text(original, encoding="utf-8")
            srv = mcp.McpServer("phone", 1, None)
            srv.bridge = MagicMock()
            srv.bridge.cmd.return_value = '[{"name":"broken"}]'
            with patch.object(srv, "_cache_path", return_value=str(cache)):
                self.assertEqual(kotlin_catalog(), srv.list_tools())
            self.assertEqual(original, cache.read_text(encoding="utf-8"))
            self.assertIsNone(srv.bridge)

    def test_duplicate_catalog_is_rejected(self):
        tool = kotlin_catalog()[0]
        with self.assertRaises(ValueError):
            mcp.McpServer._validate_catalog([tool, tool])

    def test_transport_failure_discards_bridge(self):
        from unittest.mock import MagicMock
        srv = mcp.McpServer("phone", 1, None)
        bridge = srv.bridge = MagicMock()
        bridge.cmd_body.side_effect = OSError("timed out")
        self.assertTrue(srv.call_tool("run_lua", {"script": "print(1)"}).startswith("ERR"))
        self.assertIsNone(srv.bridge)
        bridge.close.assert_called_once()

    def test_bridge_preserves_utf8_and_error_frames(self):
        import io
        bridge = mcp.PhoneBridge.__new__(mcp.PhoneBridge)
        body = "中文结果".encode("utf-8")
        bridge.f = io.BytesIO(b"OK\n" + str(len(body)).encode() + b"\n" + body)
        self.assertEqual("中文结果", bridge._recv())
        bridge.f = io.BytesIO(b"ERR\n4\noops")
        with self.assertRaises(mcp.ToolCallError):
            bridge._recv()
        bridge.f = io.BytesIO(b"OK\n8\nshort")
        with self.assertRaises(RuntimeError):
            bridge._recv()

    def test_tool_failure_keeps_healthy_bridge(self):
        from unittest.mock import MagicMock
        srv = mcp.McpServer("phone", 1, None)
        bridge = srv.bridge = MagicMock()
        bridge.cmd_body.side_effect = mcp.ToolCallError("missing script")
        self.assertTrue(srv.call_tool("run_lua", {}).startswith("ERR"))
        self.assertIs(bridge, srv.bridge)
        bridge.close.assert_not_called()

    def test_protocol_eof_discards_bridge_without_replay(self):
        from unittest.mock import MagicMock
        srv = mcp.McpServer("phone", 1, None)
        bridge = srv.bridge = MagicMock()
        bridge.cmd_body.side_effect = RuntimeError("closed")
        self.assertTrue(srv.call_tool("mem_write", {}).startswith("ERR"))
        self.assertIsNone(srv.bridge)
        bridge.cmd_body.assert_called_once()

    def test_local_info_is_not_forwarded_to_connected_phone(self):
        from unittest.mock import MagicMock
        srv = mcp.McpServer("auto", 1, None)
        srv.bridge = MagicMock()
        self.assertIn("platform=", srv.call_tool("local_info", {}))
        srv.bridge.cmd_body.assert_not_called()

    def test_argument_type_errors_are_not_forwarded(self):
        srv = mcp.McpServer("local", 1, None)
        for value in ([], "bad", 0, False):
            response = srv.handle({"id": 1, "method": "tools/call", "params": {
                "name": "local_info", "arguments": value}})
            self.assertTrue(response["result"]["isError"])


if __name__ == "__main__":
    if "--update-cache" in sys.argv:
        CACHE.write_text(json.dumps(kotlin_catalog(), ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        sys.argv.remove("--update-cache")
    unittest.main()
