"""Source-contract checks for the dedicated script UI (no Android/Gradle required).

These guard architecture and exposed workflows, not Android runtime rendering.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "app/src/main/java/com/Alive/Trace/overlay/ScriptDebugUi.kt"
ACTIONS = ROOT / "app/src/main/java/com/Alive/Trace/overlay/DebugActions.kt"


class ScriptDebugUiContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ui = UI.read_text(encoding="utf-8")
        cls.actions = ACTIONS.read_text(encoding="utf-8")

    def test_dedicated_page_entries(self):
        for entry in ("javaHooks", "il2cpp", "autorun", "executionControl"):
            self.assertRegex(self.ui, rf"\bfun {entry}\(\)")
        for forbidden in ("McpTools.call", "McpTools.listJson", "JSONObject", "JSONArray"):
            self.assertNotIn(forbidden, self.ui)

    def test_shared_typed_operations_exist(self):
        calls = set(re.findall(r"DebugActions\.(\w+)\(", self.ui))
        self.assertTrue({"ArtHookRequest", "Il2CppRequest", "artHook", "artHooks",
                         "artUnhook", "agentLogs", "il2cpp", "readAutorun",
                         "setAutorun", "kill"}.issubset(calls))
        for name in calls:
            self.assertRegex(self.actions, rf"\b(?:fun|class) {name}\(")

    def test_no_unbounded_work_queue_and_separate_control_executor(self):
        self.assertIn("SynchronousQueue<Runnable>()", self.ui)
        self.assertIn("ThreadPoolExecutor(1, 1,", self.ui)
        self.assertIn("if (control) controls else worker", self.ui)
        self.assertIn("gate.compareAndSet(false, true)", self.ui)
        self.assertIn("catch (_: RejectedExecutionException)", self.ui)
        for command in ('DebugActions.kill("script")', 'DebugActions.kill("task", id.toString())',
                        'DebugActions.kill("task", "0")'):
            self.assertIn(command, self.ui)
        self.assertIn('execute("停止当前脚本", control = true)', self.ui)
        self.assertIn('execute("取消任务 #$id", control = true)', self.ui)

    def test_autorun_is_loaded_off_thread_and_protects_unknown_content(self):
        self.assertIn('submit("读取 autorun", control = false', self.ui)
        self.assertIn("DebugActions.readAutorun(m.act)", self.ui)
        self.assertIn("require(loaded)", self.ui)
        self.assertNotIn("if (editor.isAttachedToWindow)", self.ui)
        self.assertIn("source.toByteArray(Charsets.UTF_8).size <= 1_048_576", self.ui)
        self.assertIn('DebugActions.setAutorun(m.act, "")', self.ui)

    def test_risk_confirmation_and_validation(self):
        for title in ("安装 Java Hook", "卸载 Java Hook", "保存 autorun", "关闭 autorun",
                      "停止脚本", "取消全部任务"):
            self.assertIn(f'confirm("{title}"', self.ui)
        self.assertIn("confirm(title, summary)", self.ui)
        self.assertIn("参数错误：", self.ui)
        self.assertIn("it.isFinite()", self.ui)
        self.assertIn("count <= 400", self.ui)
        self.assertIn("it >= 0", self.ui)

    def test_dialog_uses_existing_bounded_scroll_and_detaches_polling(self):
        self.assertIn("m.dialog(title, body,", self.ui)
        self.assertNotIn("ScrollView(", self.ui)
        self.assertNotIn("fillBody = true", self.ui)
        self.assertIn("output.removeCallbacks(updater)", self.ui)
        self.assertIn("while (results.size > 8)", self.ui)
        self.assertIn(".take(MAX_OUTPUT)", self.ui)


if __name__ == "__main__":
    unittest.main(verbosity=2)
