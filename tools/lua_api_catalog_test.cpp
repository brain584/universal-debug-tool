// Standalone host test: compile against Lua 5.1+ headers/library (no Android/Gradle).
#include "../app/src/main/cpp/LuaApiCatalog.h"
#include <fstream>
#include <iostream>
#include <iterator>
extern "C" {
#include "lualib.h"
}
namespace {
bool agent = false, restricted = false;
std::string output;
void Out(const std::string& line) { output += line + "\n"; }
int Api(lua_State* L) { return LuaApiCatalog::Api(L, agent, Out, restricted); }
int Help(lua_State* L) { return LuaApiCatalog::Help(L, agent, Out, restricted); }
int Stub(lua_State* L) { return luaL_error(L, "%s: requires agent", lua_tostring(L, lua_upvalueindex(1))); }
int Caps(lua_State* L) {
    lua_newtable(L);
    LuaApiCatalog::SetText(L, "mode", LuaApiCatalog::Mode(agent));
    lua_pushinteger(L, LuaApiCatalog::ApiDocs().size()); lua_setfield(L, -2, "api_count");
    int count = 0;
    for (const auto& doc : LuaApiCatalog::ApiDocs()) if (LuaApiCatalog::Available(doc.name, agent, restricted)) ++count;
    lua_pushinteger(L, count); lua_setfield(L, -2, "available_api_count");
    return 1;
}
void Check(bool condition, const char* message) { if (!condition) throw std::runtime_error(message); }
void Run(lua_State* L, const std::string& code) {
    if (luaL_dostring(L, code.c_str())) throw std::runtime_error(lua_tostring(L, -1));
}
}
int main(int argc, char** argv) {
    try {
        std::ifstream probe(argc > 1 ? argv[1] : "tools/lua_api_probe.lua");
        Check(probe.good(), "probe not found");
        std::string script((std::istreambuf_iterator<char>(probe)), {});
        for (int mode = 0; mode < 3; ++mode) {
            agent = mode == 2; restricted = mode == 1;
            lua_State* L = luaL_newstate(); luaL_openlibs(L);
            for (const auto& doc : LuaApiCatalog::ApiDocs()) {
                if (std::strcmp(doc.name, "print") == 0) continue;
                lua_pushstring(L, doc.name); lua_pushcclosure(L, Stub, 1); lua_setglobal(L, doc.name);
            }
            lua_pushcfunction(L, Api); lua_setglobal(L, "api");
            lua_pushcfunction(L, Help); lua_setglobal(L, "help");
            lua_pushcfunction(L, Caps); lua_setglobal(L, "capabilities");
            LuaApiCatalog::RegisterAliases(L);
            Run(L, script);
            Run(L, agent ? "assert(not tostring(api('hookFunc', true)):find('需注入', 1, true))"
                         : "assert(tostring(api('hookFunc', true)):find('需注入', 1, true))");
            Check(!LuaApiCatalog::Available("notAnApi", agent, restricted), "unknown API available");
            output.clear(); Run(L, "help('drawCicle'); help('hookfunc'); help('remove_all_hook')");
            Check(output.find("drawCircle(") != std::string::npos, "alias help missing");
            output.clear(); Run(L, "help('readFile')");
            Check((output.find("当前模式不可用") != std::string::npos) == restricted, "help availability mismatch");
            output.clear(); Run(L, "help() ");
            Check((output.find("readFile!") != std::string::npos) == restricted, "index availability mismatch");
            lua_close(L);
        }
        std::cout << "catalog runtime tests passed (local / restricted / agent)\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n'; return 1;
    }
}
