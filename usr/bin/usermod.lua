local usermgr = require "usermgr"
local filesystem = require "system.filesystem"
local process = require "system.process"
local util = require "system.util"

local help = [[
Usage: useradd [options] LOGIN
       useradd -D
       useradd -D [options]
Options:
  -c, --comment COMMENT    new full name of the account
  -d, --home HOME_DIR      new home directory of the account
  -h, --help               display this help message and exit
  -m, --move-home          move the user's home directory
  -s, --shell SHELL        new login shell of the account
]]

local args = assert(util.argparse({
    c = true, comment = "@c",
    d = true, home = "@d",
    h = false, help = "@h",
    m = false, ["move-home"] = "@m",
    s = true, shell = "@s"
}, ...))

if args.h then print(help) return end
if not args[1] then io.stderr:write(help .. "\n") return false end
local uid = process.getuser()
if uid ~= "root" and uid ~= args[1] then error("usermod: Permission denied.") end
local info = usermgr.getUserInfo(args[1])
if not info then error("usermod: User does not exist.") end
if args.s == "" then args.s = "/bin/cash" end
assert(usermgr.editUser(args[1], {fullName = args.c, home = args.d, shell = args.s}), "usermod: Could not modify user.")
if args.m and args.d and info.home ~= args.d then filesystem.move(info.home, args.d) end
