-- prompt 测试：输入 2 并打印 2
-- 用法：脚本页打开本文件执行 → 弹出输入框 → 输入 2 → 确定
local r = prompt({"请输入数字"}, {"2"}, {"number"})
if r == nil then
    print("已取消（拿到 nil）")
else
    print("你输入了: " .. tostring(r[1]))
    if r[1] == "2" then
        print("正确，拿到 2")
    else
        print("不是 2，拿到的是 " .. tostring(r[1]))
    end
end
