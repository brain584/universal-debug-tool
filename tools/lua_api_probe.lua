-- Safe discovery-only regression probe: local, MCP local, and injected agent.
-- Run with atrace_lua.bat tools\lua_api_probe.lua or pass as run_lua script.
-- No hooks, target addresses, file IO, FFI calls or process mutations.
local catalog = api(nil, true)
local caps = capabilities()
assert(catalog.mode == caps.mode, "catalog/capabilities mode mismatch")
assert(#catalog.functions == caps.api_count, "API count mismatch")
local seen, available = {}, 0
for _, entry in ipairs(catalog.functions) do
    assert(not seen[entry.name], "duplicate API: " .. entry.name)
    seen[entry.name] = true
    assert(type(_G[entry.name]) == "function", "missing global: " .. entry.name)
    assert(catalog.groups[entry.group], "missing group: " .. entry.name)
    assert(type(entry.available) == "boolean", "missing availability: " .. entry.name)
    if entry.available then available = available + 1 end
    local single = api(entry.name, true)
    assert(single.name == entry.name and single.available == entry.available)
end
assert(available == caps.available_api_count, "available API count mismatch")
for group, names in pairs(catalog.groups) do
    for _, name in ipairs(names) do
        assert(seen[name], "undocumented group member: " .. group .. "/" .. name)
    end
end
local aliases = 0
for alias, canonical in pairs(catalog.aliases) do
    aliases = aliases + 1
    assert(seen[canonical], "unknown canonical name: " .. canonical)
    assert(_G[alias] == _G[canonical], "alias registration mismatch: " .. alias)
    local entry = api(alias, true)
    assert(entry.canonical_name == canonical, "alias lookup mismatch: " .. alias)
    assert(entry.available == api(canonical, true).available, "alias availability mismatch: " .. alias)
    local listed = false
    for _, name in ipairs(entry.aliases) do if name == alias then listed = true end end
    assert(listed, "alias missing from entry: " .. alias)
end
if catalog.mode == "local" then
    assert(not api("hookFunc", true).available)
    assert(api("readFile", true).available == not catalog.restricted)
    local ok, err = pcall(hookfunc)
    assert(not ok and tostring(err):find("hookFunc", 1, true), "alias lost missing-agent error")
end
print(string.format("Lua API probe OK: mode=%s restricted=%s functions=%d available=%d aliases=%d",
    catalog.mode, tostring(catalog.restricted), #catalog.functions, available, aliases))
