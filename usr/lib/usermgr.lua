--- The usermgr library implements a simple API for accessing the user manager
-- service from programs.
--
-- @module usermgr

local expect = require "system.expect"
local ipc = require "system.ipc"
local process = require "system.process"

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