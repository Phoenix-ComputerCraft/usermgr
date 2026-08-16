coroutine.yield("syscall", "debug_enable", nil, false)

local ipc = require "system.ipc"
local log = require "system.log"
local process = require "system.process"
local base64 = require "system.serialization".base64
local util = require "system.util"
local sha = require "sha2"

local hashTypes = {
    ["1"] = sha.md5, ["5"] = sha.sha256, ["6"] = sha.sha512,
    [""] = "", ["!"] = "Password authentication disabled", ["*"] = "Password authentication disabled", ["*LK*"] = "User locked", ["*NP*"] = "No password set", ["!!"] = "No password set"
}
local rhashTypes = {
    [sha.md5] = "1", [sha.sha256] = "5", [sha.sha512] = "6",
    ["Password authentication disabled"] = "!", ["User locked"] = "*LK*", ["No password set"] = "!!"
}
local hashCycleCount = 5000

assert(ipc.register("usermgr"), "Could not register usermgr service. Is another instance running?")

---@class usermgr.password
---@field hashType (fun(string): string)|string
---@field salt? string
---@field password? string
---@field iterations? number
---@field lastChange? number
---@field nextChange? number
---@field expirationTime? number
---@field expirationWarning? number
---@field lockTime? number
---@field expirationDate? number

---@class usermgr.user
---@field fullName string
---@field home string
---@field shell string
---@field password? usermgr.password

---@type {[string]: usermgr.user}
local database = {}

local function reload()
    local file, err = io.open("/etc/passwd", "r")
    if not file then
        log.warn("Could not open /etc/passwd:", err)
        return
    end
    for line in file:lines() do
        local parts = util.split(line, ":", true)
        if #parts >= 7 then
            local gecos = util.split(parts[5], ",", true)
            database[parts[1]] = {
                fullName = gecos[1],
                home = parts[6],
                shell = parts[7]
            }
        end
    end
    file:close()
    file, err = io.open("/etc/shadow", "r")
    if not file then
        log.warn("Could not open /etc/shadow:", err)
        return
    end
    for line in file:lines() do
        local parts = util.split(line, ":", true)
        if #parts >= 9 then
            local pass = util.split(parts[2], "%$")
            database[parts[1]].password = {
                hashType = hashTypes[pass[1]],
                salt = pass[2] and base64.decode(pass[2]),
                password = pass[3] and base64.decode(pass[3]),
                iterations = pass[4] and tonumber(pass[4]),
                lastChange = tonumber(parts[3]),
                nextChange = tonumber(parts[4]),
                expirationTime = tonumber(parts[5]),
                expirationWarning = tonumber(parts[6]),
                lockTime = tonumber(parts[7]),
                expirationDate = tonumber(parts[8])
            }
        end
    end
    file:close()
end

local function save()
    local passwd, err = io.open("/etc/passwd", "w")
    if not passwd then
        log.warn("Could not open /etc/passwd:", err)
        return
    end
    local shadow, err2 = io.open("/etc/shadow", "w")
    if not shadow then
        passwd:close()
        log.warn("Could not open /etc/shadow:", err2)
        return
    end
    for k, v in pairs(database) do
        local pass
        if type(v.password.hashType) == "string" then pass = rhashTypes[v.password.hashType]
        else pass = "$" .. rhashTypes[v.password.hashType] .. "$" .. base64.encode(v.password.salt) .. "$" .. base64.encode(v.password.password) .. (v.password.iterations and ("$" .. v.password.iterations) or "") end
        passwd:write(("%s:x:::%s:%s:%s\n"):format(k, v.fullName or "", v.home or "", v.shell or ""))
        shadow:write(("%s:%s:%d:%s:%s:%s:%s:%s:\n"):format(k, pass, v.password.lastChange, v.password.nextChange or "", v.password.expirationTime or "", v.password.expirationWarning or "", v.password.lockTime or "", v.password.expirationDate or ""))
    end
    passwd:close()
    shadow:close()
end

reload()

local function authenticate(username, password)
    local user = database[username]
    local message
    if not user then
        return false, "Unknown user"
    end
    if user.password.hashType == "" then
        return true
    elseif type(user.password.hashType) == "string" then
        return false, user.password.hashType
    end
    if user.password.expirationTime then
        if user.password.lockTime and os.time() >= (user.password.lastChange + user.password.expirationTime + user.password.lockTime) * 86400 then
            if not user.password.expirationDate then user.password.expirationDate = math.floor(os.time() / 86400) end
            user.password.hashType = "User locked"
            user.password.password = nil
            user.password.salt = nil
            save()
            return false, "User locked"
        elseif os.time() >= (user.password.lastChange + user.password.expirationTime) * 86400 then
            if not user.password.expirationDate then user.password.expirationDate = math.floor(os.time() / 86400) save() end
            return false, "Password expired"
        elseif user.password.expirationWarning and os.time() >= (user.password.lastChange + user.password.expirationTime - user.password.expirationWarning) * 86400 then
            message = "Password expires in " .. (math.floor(os.time() / 86400) - (user.password.lastChange + user.password.expirationTime)) .. " days"
        end
    end
    local str = password .. user.password.salt
    for _ = 1, user.password.iterations or hashCycleCount do str = user.password.hashType(str) end
    if str == user.password.password then
        return true, message
    else
        return false, "Incorrect password"
    end
end

local function getTTY(param, stdin)
    if type(param) == "number" then return param
    elseif type(param) == "string" then
        if param == "pipe" then
            local buffer = ""
            local readhandle = {read = function(n)
                if #buffer == 0 then return nil end
                if n then
                    local d = buffer:sub(1, n)
                    buffer = buffer:sub(n + 1)
                    return d
                else
                    local d, e = buffer:match "^([^\n]-)\n?(.*)$"
                    if not d then return nil end
                    buffer = e
                    return d
                end
            end}
            local writehandle = {write = function(str)
                buffer = buffer .. str
            end}
            if stdin then return readhandle, writehandle
            else return writehandle, readhandle end
        end
    elseif type(param) == "table" then
        if rawget(param, "isTTY") and rawget(param, "read") == nil and rawget(param, "write") == nil then
            return param, nil
        end
    end
end

util.addEventListener("remote_event", function(event, param)
    local sender = process.getpinfo(param.sender)
    if sender == nil then
        ipc.sendEvent(param.sender, "usermgr.response.authenticate", {error = "Could not find sender process"})
        return
    end
    if param.type == "usermgr.request.authenticate" then
        if type(param.data) ~= "table" or type(param.data.user) ~= "string" or type(param.data.password) ~= "string" then
            ipc.sendEvent(param.sender, "usermgr.response.authenticate", {error = "Invalid request"})
            return
        end
        if sender.user ~= "root" then
            ipc.sendEvent(param.sender, "usermgr.response.authenticate", {error = "Permission denied"})
            return
        end
        local ok, msg = authenticate(param.data.user, param.data.password)
        if ok then ipc.sendEvent(param.sender, "usermgr.response.authenticate", {result = true, message = msg})
        else ipc.sendEvent(param.sender, "usermgr.response.authenticate", {error = msg}) end
    elseif param.type == "usermgr.request.runElevated" then
        if type(param.data) ~= "table" or type(param.data.user) ~= "string" or type(param.data.password) ~= "string" or type(param.data.executable) ~= "string" then
            ipc.sendEvent(param.sender, "usermgr.response.runElevated", {error = "Invalid request"})
            return
        end
        local ok, msg = authenticate(param.data.user, param.data.password)
        if ok then
            local stdinP, stdinU = getTTY(param.data.stdin, true)
            local stdoutP, stdoutU = getTTY(param.data.stdout, false)
            local stderrP, stderrU = getTTY(param.data.stderr, false)
            local pid = process.fork(function()
                if stdinP then util.syscall.stdin(stdinP) end
                if stdoutP then util.syscall.stdout(stdoutP) end
                if stderrP then util.syscall.stderr(stdoutP) end
                if param.data.env then
                    local vars = util.syscall.getenv()
                    for k, v in pairs(param.data.env) do vars[k] = v end
                end
                if param.data.dir then util.syscall.chdir(param.data.dir)
                else util.syscall.chdir(sender.dir) end
                -- TODO: !!IMPORTANT!! if setuser ~= user then check for admin privileges - how do we do that?
                if param.data.setuser then util.syscall.setuser(param.data.setuser) end
                return process.exec(param.data.executable, table.unpack(param.data.arguments or {}))
            end, param.data.executable)
            process.releasechild(pid, param.sender)
            ipc.sendEvent(param.sender, "usermgr.response.runElevated", {result = true, pid = pid, stdin = stdinU, stdout = stdoutU, stderr = stderrU})
        else ipc.sendEvent(param.sender, "usermgr.response.runElevated", {error = msg}) end
    elseif param.type == "usermgr.request.getUserInfo" then
        if type(param.data) ~= "table" or type(param.data.user) ~= "string" then
            ipc.sendEvent(param.sender, "usermgr.response.getUserInfo", {error = "Invalid request"})
            return
        end
        local user = database[param.data.user]
        ipc.sendEvent(param.sender, "usermgr.response.getUserInfo", {result = user and {
            name = param.data.user,
            fullName = user.fullName,
            home = user.home,
            shell = user.shell,
            lastChange = user.password.lastChange * 86400,
            nextChange = user.password.nextChange and (user.password.lastChange + user.password.nextChange) * 86400,
            expirationTime = user.password.expirationTime and (user.password.lastChange + user.password.expirationTime) * 86400,
            expirationWarning = user.password.expirationTime and user.password.expirationWarning and (user.password.lastChange + user.password.expirationTime - user.password.expirationWarning) * 86400,
            lockTime = user.password.expirationTime and user.password.lockTime and (user.password.lastChange + user.password.expirationTime + user.password.lockTime) * 86400,
            isExpired = user.password.expirationDate ~= nil,
            isLocked = user.password.hash and user.password.hash:match "^!",
            hasPassword = user.password.type ~= "No password set"
        }})
    elseif param.type == "usermgr.request.addUser" then
        if type(param.data) ~= "table" or type(param.data.user) ~= "string" or (param.data.password ~= nil and type(param.data.password) ~= "string") then
            ipc.sendEvent(param.sender, "usermgr.response.addUser", {error = "Invalid request"})
            return
        end
        if sender.user ~= "root" then
            ipc.sendEvent(param.sender, "usermgr.response.addUser", {error = "Permission denied"})
            return
        end
        if database[param.data.user] then
            ipc.sendEvent(param.sender, "usermgr.response.addUser", {error = "User already exists"})
            return
        end
        ---@type usermgr.user
        local user = {
            fullName = tostring(param.data.fullName or ""),
            home = tostring(param.data.home or ""),
            shell = tostring(param.data.shell or ""),
            password = {lastChange = math.floor(os.time() / 86400)} ---@diagnostic disable-line: missing-fields
        }
        if type(param.data.lockTime) == "number" then user.password.lockTime = param.data.lockTime end
        if param.data.password == nil then
            user.password.hashType = "No password set"
        elseif param.data.password == "" then
            user.password.hashType = ""
        else
            local salt = ""
            for _ = 1, 16 do salt = salt .. string.char(math.random(0, 255)) end
            local str = param.data.password .. salt
            user.password.hashType = sha.sha256
            local iter
            local start = os.time()
            for i = 1, hashCycleCount do
                str = user.password.hashType(str)
                if i % 250 == 0 and os.time() - start >= 4 then
                    iter = i
                    break
                end
            end
            user.password.iterations = iter
            user.password.salt = salt
            user.password.password = str
        end
        database[param.data.user] = user
        save()
        ipc.sendEvent(param.sender, "usermgr.response.addUser", {result = true})
    elseif param.type == "usermgr.request.editUser" then
        if type(param.data) ~= "table" or type(param.data.user) ~= "string" then
            ipc.sendEvent(param.sender, "usermgr.response.editUser", {error = "Invalid request"})
            return
        end
        if sender.user ~= "root" and sender.user ~= param.data.user then
            ipc.sendEvent(param.sender, "usermgr.response.editUser", {error = "Permission denied"})
            return
        end
        local user = database[param.data.user]
        if not user then
            ipc.sendEvent(param.sender, "usermgr.response.editUser", {error = "User does not exist"})
            return
        end
        if type(param.data.fullName) == "string" then user.fullName = param.data.fullName end
        if type(param.data.home) == "string" then user.home = param.data.home end
        if type(param.data.shell) == "string" then user.shell = param.data.shell end
        save()
        ipc.sendEvent(param.sender, "usermgr.response.editUser", {result = true})
    elseif param.type == "usermgr.request.removeUser" then
        if type(param.data) ~= "table" or type(param.data.user) ~= "string" then
            ipc.sendEvent(param.sender, "usermgr.response.removeUser", {error = "Invalid request"})
            return
        end
        if sender.user ~= "root" then
            ipc.sendEvent(param.sender, "usermgr.response.removeUser", {error = "Permission denied"})
            return
        end
        if not database[param.data.user] then
            ipc.sendEvent(param.sender, "usermgr.response.removeUser", {error = "User does not exist"})
            return
        end
        database[param.data.user] = nil
        save()
        ipc.sendEvent(param.sender, "usermgr.response.removeUser", {result = true})
    elseif param.type == "usermgr.request.setPassword" then
        if type(param.data) ~= "table" or type(param.data.user) ~= "string" or (param.data.password ~= nil and type(param.data.password) ~= "string") then
            ipc.sendEvent(param.sender, "usermgr.response.setPassword", {error = "Invalid request"})
            return
        end
        if sender.user ~= "root" then
            ipc.sendEvent(param.sender, "usermgr.response.setPassword", {error = "Permission denied"})
            return
        end
        local user = database[param.data.user]
        if not user then
            ipc.sendEvent(param.sender, "usermgr.response.setPassword", {error = "Unknown user"})
            return
        end
        if param.data.password == nil then
            if param.data.isLocked == true then
                if user.password.password then user.password.password = "!" .. user.password.password end
            elseif param.data.isLocked == false then
                if user.password.password then user.password.password = user.password.password:gsub("^!*", "") end
            elseif param.data.expirationTime then
                user.password.expirationTime = user.password.lastChange + param.data.expirationTime
            else
                user.password.hashType = "No password set"
                user.password.salt, user.password.password = nil, nil
            end
        else
            local salt = ""
            for _ = 1, 16 do salt = salt .. string.char(math.random(0, 255)) end
            local str = param.data.password .. salt
            user.password.hashType = sha.sha256
            local iter
            local start = os.time()
            for i = 1, hashCycleCount do
                str = user.password.hashType(str)
                if i % 250 == 0 and os.time() - start >= 4 then
                    iter = i
                    break
                end
            end
            user.password.iterations = iter
            user.password.salt = salt
            user.password.password = str
            user.password.lastChange = math.floor(os.time() / 86400)
            if type(param.data.nextChange) == "number" then user.password.nextChange = param.data.nextChange end
            if type(param.data.expirationTime) == "number" then user.password.expirationTime = param.data.expirationTime end
            if type(param.data.expirationWarning) == "number" then user.password.expirationWarning = param.data.expirationWarning end
            if type(param.data.lockTime) == "number" then user.password.lockTime = param.data.lockTime end
        end
        save()
        ipc.sendEvent(param.sender, "usermgr.response.setPassword", {result = true})
    --elseif param.type == "usermgr.request.authCache" then

    elseif param.type:match("^usermgr%.request%.") then
        ipc.sendEvent(param.sender, param.type:gsub("^usermgr%.request%.", "usermgr.response."), {error = "Unknown request"})
    end
end)

util.runEvents()
