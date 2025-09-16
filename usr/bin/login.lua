coroutine.yield("syscall", "debug_enable", nil, false)

local usermgr = require "usermgr"
local ipc = require "system.ipc"
local process = require "system.process"
local terminal = require "system.terminal"
local util = require "system.util"

if not terminal.istty() then return false end
print()
while ipc.lookup("usermgr") == nil do util.sleep(0.1) end
if process.getuser() ~= "root" then error("This program must be run as root. Make sure the setuser bit is set.") end

for _, v in pairs(ipc.signal) do ipc.sigaction(v, nil) end
ipc.sigaction(ipc.signal.SIGHUP, function() return process.exit(-1) end)

while true do
    print("Phoenix " .. util.syscall.version() .. "\n")
    io.stdout:write("login: ")
    local user = io.stdin:read()
    for i = 1, 3 do
        io.stdout:write("Password: ")
        terminal.termctl({echo = false})
        local pass = io.stdin:read()
        terminal.termctl({echo = true})
        print()
        local ok, msg = usermgr.authenticate(user, pass)
        if msg then print(msg) end
        if not ok and (msg == "No password set" or msg == "Password expired") then
            repeat until process.run("/usr/bin/passwd.lua", user) -- TODO: change this path!!!
        end
        if ok then
            local motd = io.open("/etc/motd", "r")
            if motd then
                print(motd:read("*a"))
                motd:close()
            end
            local data = usermgr.getUserInfo(user)
            local pid = process.fork(function()
                process.setuser(user)
                if data and data.home then process.getenv().HOME = data.home process.chdir(data.home) end
                if data and data.shell then process.exec(data.shell)
                else process.exec("/bin/sh") end
            end)
            for _, v in pairs(ipc.signal) do ipc.sigaction(v, function() ipc.kill(pid, v) end) end
            ipc.sigaction(ipc.signal.SIGHUP, function() ipc.kill(pid, ipc.signal.SIGHUP) return process.exit(-1) end)
            repeat local event, param = coroutine.yield() until event == "process_complete" and param.id == pid
            for _, v in pairs(ipc.signal) do ipc.sigaction(v, nil) end
            ipc.sigaction(ipc.signal.SIGHUP, function() return process.exit(-1) end)
            break
        else
            if i == 3 then print("login: 3 incorrect password attempts\n") util.sleep(2) end
        end
    end
end
