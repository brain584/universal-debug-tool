-- menu 测试：验证"选完脚本继续跑"，直到选「退出」才结束
function Main()
    local m = luaMenu({"功能1", "功能2", "退出"}, nil, "Sx")
    if m == 1 then log("执行功能1") end
    if m == 2 then log("执行功能2") end
    if m == 3 then return false end
    return true
end

while true do
    local keep = Main()
    print("回到循环：脚本还在跑")
    if not keep then break end
end
print("走到 exit 部分")
