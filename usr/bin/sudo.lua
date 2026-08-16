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

local caller = process.getuser()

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
local command = table.remove(args, 1)
local path = util.syscall.getenv().PATH
local executable
if command:find "/" or type(path) ~= "string" then
    executable = command
else
    for dir in path:gmatch "[^:]+" do
        local p = util.syscall.combine(dir, command)
        local s = util.syscall.stat(p)
        if not s then
            p = util.syscall.combine(dir, command .. ".lua")
            s = util.syscall.stat(p)
        end
        if s and s.type ~= "directory" then executable = p break end
    end
end
if not executable then error(command .. ": No such file") end
local options = {arguments = args, setuser = user ~= "root" and user or nil, takestdio = true}
local data = usermgr.getUserInfo(user)
if data and data.home then
    options.env = {HOME = data.home}
    options.dir = data.home
end
local pid, msg = usermgr.runElevated(caller, pass, executable, options)
if pid then
    for _, v in pairs(ipc.signal) do ipc.sigaction(v, function() ipc.kill(pid, v) end) end
    repeat local event, param = coroutine.yield() until event == "process_complete" and param.id == pid
else
    if msg then print(msg) end
    print("sudo: Sorry")
end