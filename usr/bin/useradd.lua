local usermgr = require "usermgr"
local filesystem = require "system.filesystem"
local process = require "system.process"
local util = require "system.util"

local help = [[
Usage: useradd [options] LOGIN
       useradd -D
       useradd -D [options]
Options:
  -b, --base-dir BASE_DIR  base directory for the home directory of the new account
  -c, --comment COMMENT    full name of the new account
  -d, --home-dir HOME_DIR  home directory of the new account
  -D, --defaults           print or change default useradd configuration
  -f, --inactive INACTIVE  password inactivity period of the new account
  -h, --help               display this help message and exit
  -k, --skel SKEL_DIR      use this alternative skeleton directory
  -K, --key KEY=VALUE      override /etc/login.defs defaults
  -m, --create-home        create the user's home directory
  -M, --no-create-home     do not create the user's home directory
  -p, --password PASSWORD  password of the new account
  -s, --shell SHELL        login shell of the new account
]]

local args = assert(util.argparse({
    b = true, ["base-dir"] = "@b",
    c = true, comment = "@c",
    d = true, ["home-dir"] = "@d",
    D = false, defaults = "@D",
    f = "number", inactive = "@f",
    h = false, help = "@h",
    k = true, skel = "@k",
    K = "multiple", key = "@K",
    m = false, ["create-home"] = "@m",
    M = false, ["no-create-home"] = "@M",
    p = true, password = "@p",
    s = true, shell = "@s"
}, ...))

if args.h then
    print(help)
    return
end

local defaults = {
    HOME = "/home",
    INACTIVE = -1,
    SHELL = "/bin/cash",
    SKEL = "/etc/skel"
}
do
    local file = io.open("/etc/default/useradd", "r")
    if file then
        for line in file:lines() do
            local key, value = line:gsub("#.*$", ""):match "^([^=]+)=(.*)$"
            if key and value then defaults[key] = type(defaults[key]) == "number" and tonumber(value) or value end
        end
        file:close()
    end
end
for _, line in ipairs(args.K or {}) do
    local key, value = line:match "^([^=]+)=(.*)$"
    if key and value then defaults[key] = type(defaults[key]) == "number" and tonumber(value) or value end
end

if args.D then
    if args.b or args.f or args.s then
        if process.getuser() ~= "root" then error("useradd: Permission denied.") end
        if args.b then defaults.HOME = args.b end
        if args.f then defaults.INACTIVE = args.f end
        if args.s then defaults.SHELL = args.s end
        local file = assert(io.open("/etc/default/useradd", "w"))
        for k, v in pairs(defaults) do file:write(k .. "=" .. v .. "\n") end
        file:close()
    else
        for k, v in pairs(defaults) do print(k .. "=" .. v) end
    end
    return
end

if not args[1] then io.stderr:write(help .. "\n") return false end
if process.getuser() ~= "root" then error("useradd: Permission denied.") end
local home = args.d or filesystem.combine(args.b or defaults.HOME, args[1])
local lockTime = args.f or defaults.INACTIVE
if lockTime < 0 then lockTime = nil end
assert(usermgr.addUser(args[1], args.p, {
    fullName = args.c,
    home = home,
    shell = args.s or defaults.SHELL,
    lockTime = lockTime
}))
if args.m and not args.M then
    filesystem.mkdir(home)
    filesystem.chmod(home, args[1], "rwx")
    filesystem.chmod(home, nil, "r-x")
    filesystem.chown(home, args[1])
    local skel = args.k or defaults.SKEL
    if skel and filesystem.isDir(skel) then
        local function chown(path)
            local stat = filesystem.stat(path, true)
            if stat.permissions[stat.owner] then filesystem.chmod(path, args[1], stat.permissions[stat.owner]) end
            filesystem.chown(path, args[1])
            if stat.type == "directory" then for _, v in ipairs(filesystem.list(path)) do chown(filesystem.combine(path, v)) end end
        end
        for _, v in ipairs(filesystem.list(skel)) do
            filesystem.copy(filesystem.combine(skel, v), filesystem.combine(home, v), true)
            chown(filesystem.combine(home, v))
        end
    end
end
