"""Compile/run the production condition parser/evaluator on a host without Android."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'app/src/main/cpp/injector/src/BreakpointService.cpp').read_text(encoding='utf-8')


def block(start, end):
    return SOURCE.split(start, 1)[1].split(end, 1)[0]


class ConditionTest(unittest.TestCase):
    def test_production_parser_and_evaluator(self):
        compiler = shutil.which('clang++') or shutil.which('g++')
        if not compiler:
            self.skipTest('C++ host compiler unavailable')
        code = r'''
#include <string>
#include <vector>
#include <cstdint>
#include <climits>
#include <cstdlib>
#include <cerrno>
#include <limits>
#include <cstring>
#include <cassert>
int RegIndexByName(const std::string& n) { return n == "x0" ? 0 : n == "x1" ? 1 : -1; }
bool ReadTargetBytes(uint64_t p, void* out, size_t n) {
    if (!p || p < 4096) return false;
    memcpy(out, reinterpret_cast<void*>(p), n); return true;
}
'''
        code += 'struct CondAtom {' + block('struct CondAtom {', 'struct CaptureConfig {')
        code += 'static bool ParseUnsigned(' + block('static bool ParseUnsigned(', 'static bool ReadTargetBytes(')
        code += 'static bool CompareValue(' + block('static bool CompareValue(', '// Bound the service output pipe.')
        code += r'''
int main() {
 std::vector<CondAtom> atoms; std::string err;
 auto parse = [&](const std::string& text) { err.clear(); return ParseCondition(text, atoms, err); };
 assert(parse("count>=2&&count%2==0"));
 assert(!EvalAtoms(atoms, 1, {}, false)); assert(EvalAtoms(atoms, 2, {}, false));
 assert(!EvalAtoms(atoms, 3, {}, false)); assert(EvalAtoms(atoms, 4, {}, false));
 assert(parse("x0==0xb400000000000001"));
 assert(EvalAtoms(atoms, 1, {0xb400000000000001ULL}, true));
 assert(!EvalAtoms(atoms, 1, {1}, true)); assert(!EvalAtoms(atoms, 1, {1}, false));
 uint32_t memory = 0x12345678;
 assert(parse("mem:x1:4==0x12345678"));
 assert(EvalAtoms(atoms, 1, {0, uint64_t(uintptr_t(&memory))}, true));
 assert(!EvalAtoms(atoms, 1, {0, 0}, true));
 for (auto bad : {"", "&&", "count==1&&", "count==1;;x0==2", "count%0==1",
                  "x99==1", "x0=1", "mem:x0:4bad==1", "mem:x0:3==1",
                  "mem:x0+0xffffffffffffffff:4==1", "count>=-1"}) assert(!parse(bad));
 assert(parse("x0==1;count>=2,mem:x1:4!=0"));
}
'''
        with tempfile.TemporaryDirectory(prefix='bp-condition-') as directory:
            src = Path(directory) / 'test.cpp'
            exe = Path(directory) / 'test.exe'
            src.write_text(code, encoding='utf-8')
            subprocess.run([compiler, '-std=c++17', '-Wall', '-Wextra', str(src), '-o', str(exe)], check=True)
            subprocess.run([str(exe)], check=True)

    def test_filter_precedes_records(self):
        emit = block('static void EmitHit(', 'static void DrainEvent(')
        self.assertLess(emit.index('++filter.observed'), emit.index('EvalAtoms('))
        self.assertLess(emit.index('EvalAtoms('), emit.index('++filter.matched'))
        self.assertLess(emit.index('++filter.matched'), emit.index('EmitCapture('))
        self.assertLess(emit.index('EmitCapture('), emit.index('RateAllow('))
        self.assertLess(emit.index('RateAllow('), emit.index('"HIT addr='))
        self.assertNotIn('ptrace(', SOURCE)
        client = (ROOT / 'app/src/main/cpp/backend/jni/src/bp/BpService.cpp').read_text(encoding='utf-8')
        self.assertIn('m_captureReplyToken == token', client)
        self.assertIn('ValidConditionText(condition)', client)

    def test_batched_commands_without_third_write(self):
        import os
        import queue
        import threading
        if os.name != 'nt':
            self.skipTest('Windows pipe host harness')
        compiler = shutil.which('clang++') or shutil.which('g++')
        if not compiler:
            self.skipTest('C++ host compiler unavailable')
        init = block('int RunBreakpointService(pid_t targetPid) {', 'if (geteuid()')
        code = '#include <cstdio>\n#include <windows.h>\n#include <io.h>\nint main() {\n' + init + r'''
 for (int i=0; i<2;) {
   DWORD ready=0;
   PeekNamedPipe((HANDLE)_get_osfhandle(_fileno(stdin)), nullptr, 0, nullptr, &ready, nullptr);
   if (!ready) { Sleep(1); continue; }
   char line[512]; if (!fgets(line, sizeof(line), stdin)) return 1;
   printf("ACK %s", line); fflush(stdout); ++i;
 }
}
'''
        with tempfile.TemporaryDirectory(prefix='bp-pipe-') as directory:
            src = Path(directory) / 'pipe.cpp'; exe = Path(directory) / 'pipe.exe'
            src.write_text(code, encoding='utf-8')
            subprocess.run([compiler, '-std=c++17', str(src), '-o', str(exe)], check=True)
            proc = subprocess.Popen([str(exe)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            replies = queue.Queue()
            def read():
                for line in proc.stdout:
                    replies.put(line.strip())
            threading.Thread(target=read, daemon=True).start()
            try:
                proc.stdin.write('condition 1000 1 count>=2\nconfig 1000 2\n'); proc.stdin.flush()
                self.assertEqual(replies.get(timeout=3), 'ACK condition 1000 1 count>=2')
                self.assertEqual(replies.get(timeout=3), 'ACK config 1000 2')
                self.assertEqual(proc.wait(timeout=3), 0)
            finally:
                if proc.poll() is None: proc.kill(); proc.wait()
                proc.stdin.close(); proc.stdout.close()

    def test_checked_set_reports_thread_coverage(self):
        self.assertIn('std::string* details = nullptr', SOURCE)
        self.assertIn('"threads=" + std::to_string(ok) + " failed=" + std::to_string(fail)', SOURCE)
        self.assertIn('SetBreakpoint(addr, type, len, error, &details)', SOURCE)
        self.assertIn('reply("OK breakpoint installed " + details)', SOURCE)

    def test_ui_and_jni_contract(self):
        ui = (ROOT / 'app/src/main/java/com/Alive/Trace/overlay/BpPage.kt').read_text(encoding='utf-8')
        native = (ROOT / 'app/src/main/java/com/Alive/Trace/overlay/Native.kt').read_text(encoding='utf-8')
        jni = (ROOT / 'app/src/main/cpp/overlay_bridge.cpp').read_text(encoding='utf-8')
        for name in ('bpCondition', 'bpConfig', 'bpSetChecked'):
            self.assertIn('external fun ' + name, native)
            self.assertIn('NativeBridge_' + name, jni)
            self.assertIn('NativeBridge.' + name, ui)
        self.assertNotIn('NativeBridge.bpSet(a,', ui)
        for capability in ('bpCapture', 'bpJavaStack', 'bpClearAll', 'bpCounts'):
            self.assertIn('NativeBridge.' + capability, ui)
        self.assertIn('if (result.startsWith("OK")) m.onUi', ui)
        self.assertIn('if (!filter.startsWith("OK"))', ui)
        advanced = ui.split('private fun showAdvanced()', 1)[1].split('private fun waitNextHit()', 1)[0]
        command = ui.split('private fun command(', 1)[1].split('private fun showAdvanced()', 1)[0]
        self.assertNotIn('ScrollView(ctx)', advanced)
        self.assertNotIn('ScrollView(ctx)', command)
        self.assertIn('keepOpenOnPrimary = true', advanced)
        self.assertIn('if (save()) m.dismissTopDialog()', advanced)


if __name__ == '__main__':
    unittest.main()
