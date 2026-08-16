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
local user = table.remove(args, 1) or "root"
io.stdout:write("Password: ")
terminal.termctl({echo = false})
local pass = io.stdin:read()
terminal.termctl({echo = true})
print()
local data = usermgr.getUserInfo(user)
local options = {arguments = args, setuser = user ~= "root" and user or nil, takestdio = true}
local executable
if shell then executable = shell
elseif data and data.shell then executable = data.shell
else executable = "/bin/sh" end
if data and data.home then
    options.env = {HOME = data.home}
    options.dir = data.home
end
local pid, msg = usermgr.runElevated(user, pass, executable, options)
if pid then
    for _, v in pairs(ipc.signal) do ipc.sigaction(v, function() ipc.kill(pid, v) end) end
    repeat local event, param = coroutine.yield() until event == "process_complete" and param.id == pid
else
    if msg then print(msg) end
    print("su: Sorry")
end
