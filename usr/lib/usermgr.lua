--- The usermgr library implements a simple API for accessing the user manager
-- service from programs.
--
-- @module usermgr

local expect = require "system.expect"
local ipc = require "system.ipc"
local process = require "system.process"
local util = require "system.util"

local usermgr = {}

local pid

local function request(type, args)
    if not pid then pid = ipc.lookup("usermgr") end
    if not pid then error("Could not connect to user authentication service", 2) end
    ipc.sendEvent(pid, "usermgr.request." .. type, args)
    local _, param = ipc.receiveEvent(pid, "usermgr.response." .. type, 5)
    if not param then error("Timed out waiting for user authentication service", 2) end
    return param
end

--- Authenticates user information with the user service.
-- This requires root permissions.
-- @tparam string user The user to authenticate
-- @tparam string password The password for the user
-- @treturn boolean Whether the username and password are correct
-- @treturn string|nil A message to display with the result, if available
function usermgr.authenticate(user, password)
    expect(1, user, "string")
    expect(2, password, "string")
    if process.getuser() ~= "root" then error("Permission denied", 2) end
    local res = request("authenticate", {user = user, password = password})
    return res.result or false, res.error or res.message
end

--- Runs a process as another user after authentication.
-- This is intended to be a safer alternative to sudo+setuser.
-- @tparam string user The user to authenticate
-- @tparam string password The password for the user
-- @tparam string executable The absolute path to the program to run
-- @tparam[opt] {stdin=number|string|TTY|nil,stdout=number|string|TTY|nil,stderr=number|string|TTY|nil,env=table|nil,dir=string|nil,setuser=string|nil,arguments=[string],takestdio=boolean|nil} options Options to set on the new process before execution. Pass `"pipe"` as a TTY to create a new pipe.
-- @treturn[1] number The PID of the new process
-- @treturn[1] {stdin=table|nil,stdout=table|nil,stderr=table|nil} A table containing handles to any created pipes
-- @treturn[2] nil If authentication failed.
-- @treturn[2] string An error message explaining the failure
function usermgr.runElevated(user, password, executable, options)
    expect(1, user, "string")
    expect(2, password, "string")
    expect(3, executable, "string")
    local data = {user = user, password = password, executable = executable}
    if expect(4, options, "table", "nil") then
        data.stdin = expect.field(options, "stdin", "number", "string", "TTY", "nil")
        data.stdout = expect.field(options, "stdout", "number", "string", "TTY", "nil")
        data.stderr = expect.field(options, "stderr", "number", "string", "TTY", "nil")
        data.env = expect.field(options, "env", "table", "nil")
        data.dir = expect.field(options, "dir", "string", "nil")
        data.setuser = expect.field(options, "setuser", "string", "nil")
        expect.field(data, "takestdio", "boolean", "nil")
    end
    local res = request("runElevated", data)
    if not res.result then return nil, res.error end
    for _ = 1, 5 do
        if pcall(process.acceptchild, res.pid, options.takestdio) then break end
        util.sleep(0.05)
    end
    return res.pid, res
end

--- Returns a table with information about a user.
-- @tparam string user The user to lookup
-- @treturn table|nil The information for the user
function usermgr.getUserInfo(user)
    expect(1, user, "string")
    local res = request("getUserInfo", {user = user})
    if res.error then error(res.error, 2) end
    return res.result
end

--- Adds a new user to the user database.
-- This requires root permissions.
-- @tparam string user The user to add
-- @tparam[opt] string password The password for the user - if nil, the user will
-- have to set their password on next login; if `""`, the user will not require
-- a password to log in
-- @tparam[opt] table options Any additional options to set for the user, such
-- as home directory, full name, and shell
-- @treturn boolean Whether the request succeeded
function usermgr.addUser(user, password, options)
    expect(1, user, "string")
    expect(2, password, "string", "nil")
    options = expect(3, options, "table", "nil") or {}
    expect.field(options, "fullName", "string", "nil")
    expect.field(options, "home", "string", "nil")
    expect.field(options, "shell", "string", "nil")
    options.user = user
    options.password = password
    if process.getuser() ~= "root" then error("Permission denied", 2) end
    local res = request("addUser", options)
    if res.error then error(res.error, 2) end
    return res.result or false
end

--- Removes a user from the user database.
-- This requires root permissions.
-- @tparam string user The user to remove
-- @treturn boolean Whether the request succeeded
function usermgr.removeUser(user)
    expect(1, user, "string")
    if process.getuser() ~= "root" then error("Permission denied", 2) end
    local res = request("removeUser", {user = user})
    if res.error then error(res.error, 2) end
    return res.result or false
end

--- Changes user options for a user, not including password.
-- This requires root permissions unless editing the current user.
-- @tparam string user The user to edit
-- @tparam table options The options to modify
-- @treturn boolean Whether the request succeeded
function usermgr.editUser(user, options)
    expect(1, user, "string")
    expect(2, options, "table")
    expect.field(options, "fullName", "string", "nil")
    expect.field(options, "home", "string", "nil")
    expect.field(options, "shell", "string", "nil")
    options.user = user
    local uid = process.getuser()
    if uid ~= "root" and uid ~= user then error("Permission denied", 2) end
    local res = request("editUser", options)
    if res.error then error(res.error, 2) end
    return res.result or false
end

--- Changes the password for a user.
-- This requires root permissions.
-- @tparam string user The user to edit
-- @tparam string|nil password The new password to set
-- @tparam[opt] {nextChange:number,expirationTime:number,expirationWarning:number,lockTime:number,isLocked:boolean} options Any expiration options to set
-- @treturn boolean Whether the request succeeded
function usermgr.setPassword(user, password, options)
    expect(1, user, "string")
    expect(2, password, "string", "nil")
    options = expect(3, options, "table", "nil") or {}
    expect.field(options, "nextChange", "number", "nil")
    expect.field(options, "expirationTime", "number", "nil")
    expect.field(options, "expirationWarning", "number", "nil")
    expect.field(options, "lockTime", "number", "nil")
    expect.field(options, "isLocked", "boolean", "nil")
    if process.getuser() ~= "root" then error("Permission denied", 2) end
    options.user, options.password = user, password
    local res = request("setPassword", options)
    if res.error then error(res.error, 2) end
    return res.result or false
end

return usermgr