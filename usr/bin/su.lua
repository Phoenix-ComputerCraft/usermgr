coroutine.yield("syscall", "debug_enable", nil, false)

local usermgr = require "usermgr"
local ipc = require "system.ipc"
local process = require "system.process"
local terminal = require "system.terminal"
local util = require "system.util"

if not terminal.istty() then return false end
local args = assert(util.argparse({
    [""] = {
        stopProcessingOnPositionalArgument = true
    },
    s = true, shell = "@s"
}, ...))
local shell = args.s or args.shell
local user = args[1] or "root"
io.stdout:write("Password: ")
terminal.termctl({echo = false})
local pass = io.stdin:read()
terminal.termctl({echo = true})
print()
local ok, msg = usermgr.authenticate(user, pass)
if msg then print(msg) end
if ok then
    local data = usermgr.getUserInfo(user)
    local pid = process.fork(function()
        process.setuser(user)
        if data and data.home then process.getenv().HOME = data.home process.chdir(data.home) end
        if shell then process.exec(shell, table.unpack(args, 2))
        elseif data and data.shell then process.exec(data.shell, table.unpack(args, 2))
        else process.exec("/bin/sh", table.unpack(args, 2)) end
    end)
    for _, v in pairs(ipc.signal) do ipc.sigaction(v, function() ipc.kill(pid, v) end) end
    repeat local event, param = coroutine.yield() until event == "process_complete" and param.id == pid
else print("su: Sorry") end
