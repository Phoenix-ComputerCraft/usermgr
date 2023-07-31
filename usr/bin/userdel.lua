local usermgr = require "usermgr"
local filesystem = require "system.filesystem"
local process = require "system.process"
local util = require "system.util"

local help = [[
Usage: userdel [options] LOGIN
Options:
  -f, --force   force some actions that would fail otherwise
                e.g. removal of user still logged in
                or files, even if not owned by the user
  -h, --help    display this help message and exit
  -r, --remove  remove home directory
]]

local args = assert(util.argparse({f = false, force = "@f", h = false, help = "@h", r = false, remove = "@r"}, ...))
if args.h then print(help) return end
if not args[1] then io.stdout:write(help .. "\n") return false end
if process.getuser() ~= "root" then error("userdel: Permission denied.") end
local info = usermgr.getUserInfo(args[1])
if not info then error("userdel: User does not exist.") end
if not args.f then
    local proctab = process.getplist()
    for _, v in ipairs(proctab) do if process.getpinfo(v).user == args[1] then error("userdel: User is currently logged in.") end end
end
assert(usermgr.removeUser(args[1]), "userdel: Could not delete user.")
if args.r and info.home then filesystem.remove(info.home) end
