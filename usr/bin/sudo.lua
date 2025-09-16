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
    D = true, chdir = "@D",
    E = false, ["preserve-env"] = "@E",
    H = false, ["set-home"] = "@H",
    i = false, login = "@i",
    K = false, ["remove-timestamp"] = "@K",
    k = false, ["reset-timestamp"] = "@k",
    l = false, list = "@l",
    n = false, ["non-interactive"] = "@n",
    p = true, prompt = "@p",
    R = true, chroot = "@R",
    s = false, shell = "@s",
    U = true, ["other-user"] = "@U",
    T = "number", ["command-timeout"] = "@T",
    u = true, user = "@u",
    v = false, validate = "@v",
    V = false, version = "@V",
    h = false, help = "@h"
}, ...))

local uid, caller = process.getuser()
if uid ~= "root" then error("This program must be run as root. Make sure the setuser bit is set.") end

if not args[1] or args.h then
    print(":help")
    return
end

-- TODO: sudoers, caching
local user = args.u or args.user or "root"
io.stdout:write("Password: ")
terminal.termctl({echo = false})
local pass = io.stdin:read()
terminal.termctl({echo = true})
print()
local ok, msg = usermgr.authenticate(caller, pass)
if msg then print(msg) end
if ok then
    local data = usermgr.getUserInfo(user)
    local pid = process.fork(function()
        process.setuser(user)
        if data and data.home then process.getenv().HOME = data.home process.chdir(data.home) end
        process.execp(table.unpack(args))
    end)
    for _, v in pairs(ipc.signal) do ipc.sigaction(v, function() ipc.kill(pid, v) end) end
    repeat local event, param = coroutine.yield() until event == "process_complete" and param.id == pid
else print("sudo: Sorry") end