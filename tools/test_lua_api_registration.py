"""Source-level guard for Android-only registration; no device or Gradle needed."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
CATALOG = (ROOT / "app/src/main/cpp/LuaApiCatalog.h").read_text(encoding="utf-8")
LOCAL = (ROOT / "app/src/main/cpp/locallua.cpp").read_text(encoding="utf-8")
AGENT = (ROOT / "app/src/main/cpp/agent/jni/lua/LuaEngine.h").read_text(encoding="utf-8")


def between(text, start, end):
    return text.split(start, 1)[1].split(end, 1)[0]


class RegistrationTest(unittest.TestCase):
    def test_catalog_and_agent_registration_match(self):
        docs = re.findall(r'\{"(\w+)",', between(CATALOG, 'kDocs = {', 'return kDocs;'))
        self.assertEqual(len(docs), len(set(docs)))
        aliases = dict(re.findall(r'\{"(\w+)", "(\w+)"\}',
                                 between(CATALOG, 'ApiAliases() {', 'return aliases;')))
        registered = set(re.findall(r'\{"(\w+)",', between(AGENT, 'kGlobalFuncs[] = {', '{nullptr, nullptr}')))
        helpers = set(re.findall(r'function (\w+)\(', AGENT))
        self.assertFalse(set(docs) - registered - helpers - aliases.keys())
        self.assertTrue(set(aliases.values()) <= set(docs))
        self.assertFalse(set(aliases) & registered, 'aliases must register only via shared map')
        for source in (LOCAL, AGENT):
            self.assertIn('LuaApiCatalog::RegisterAliases(L);', source)
        self.assertLess(AGENT.index('luaL_register(L, "_G", kGlobalFuncs);'),
                        AGENT.index('LuaApiCatalog::RegisterAliases(L);'))

    def test_local_common_functions_exist(self):
        common = re.findall(r'"(\w+)"', between(CATALOG, 'common[] = {', '};'))
        local_names = set(re.findall(r'lua_register\(L, "(\w+)"', LOCAL))
        local_names.update(re.findall(r'function (\w+)\(', LOCAL))
        local_names.update(('luaMenu', 'luaMultiMenu', 'prompt', 'drawCicle'))
        self.assertFalse(set(common) - local_names)
        self.assertIn('LuaApiCatalog::RequiresInjection(doc.name)', LOCAL)


if __name__ == '__main__':
    unittest.main()
