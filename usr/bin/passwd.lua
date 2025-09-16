coroutine.yield("syscall", "debug_enable", nil, false)

local usermgr = require "usermgr"
local process = require "system.process"
local terminal = require "system.terminal"
local util = require "system.util"

if not terminal.istty() then return false end
local uid, caller = process.getuser()
caller = caller or uid
if uid ~= "root" then error("This program must be run as root. Make sure the setuser bit is set.") end
local args = assert(util.argparse({
    a = false, all = "@a",
    d = false, delete = "@d",
    e = false, expire = "@e",
    h = false, help = "@h",
    i = "number", inactive = "@i",
    k = false, ["keep-tokens"] = "@k",
    l = false, lock = "@l",
    n = "number", mindays = "@n",
    q = false, quiet = "@q",
    S = false, status = "@S",
    u = false, unlock = "@u",
    w = "number", warndays = "@w",
    x = "number", maxdays = "@x"
}, ...))

if args.h then
    print[[
Usage: passwd [options] [LOGIN]
Options:
  -a, --all                 report password status on all accounts
  -d, --delete              delete the password for the named account
  -e, --expire              force expire the password for the named account
  -h, --help                display this help message and exit
  -k, --keep-tokens         change password only if expired
  -i, --inactive INACTIVE   set password inactive after expiration to INACTIVE
  -l, --lock                lock the password of the named account
  -n, --mindays MIN_DAYS    set minimum number of days before password change to MIN_DAYS
  -q, --quiet               quiet mode
  -S, --status              report password status on the named account
  -u, --unlock              unlock the password of the named account
  -w, --warndays WARN_DAYS  set expiration warning days to WARN_DAYS
  -x, --maxdays MAX_DAYS    set maximum number of days before password change to MAX_DAYS 
]]
    return
elseif args.S then
    local function show(user)
        local info = usermgr.getUserInfo(user)
        if not info then print("passwd: could not find user") return end
        print(user, info.hasPassword and (info.isLocked and "L" or "P") or "NP",
            os.date("%F", info.lastChange), info.nextChange and (info.nextChange - info.lastChange) / 86400 or 0,
            info.expirationTime and (info.expirationTime - info.lastChange) / 86400 or 0,
            info.expirationWarning and (info.expirationTime - info.expirationWarning) / 86400 or 0,
            -1 -- TODO: figure out what this means/how to display it
        )
    end
    if args.a then
        if caller ~= "root" then error("passwd: Permission denied.") end
        for line in io.lines("/etc/passwd") do show(line:match("^[^:]+")) end
    else show(caller) end
    return
end

local user = args[1] or caller
if args.d then
    assert(caller == "root", "passwd: Permission denied.")
    return usermgr.setPassword(user, nil)
elseif args.e then
    assert(caller == "root", "passwd: Permission denied.")
    return usermgr.setPassword(user, nil, {expirationTime = 0})
elseif args.l then
    assert(caller == "root", "passwd: Permission denied.")
    return usermgr.setPassword(user, nil, {isLocked = true})
elseif args.u then
    assert(caller == "root", "passwd: Permission denied.")
    return usermgr.setPassword(user, nil, {isLocked = false})
else
    local info = usermgr.getUserInfo(user)
    if not info then
        io.stderr:write("passwd: User not found.\n")
        return false
    end
    if info.isLocked then
        io.stderr:write("passwd: User is locked.\n")
        return false
    end
    if not args.q then print("Changing password for " .. user .. ".") end
    local oldpw
    if caller ~= "root" then
        if not args.q then io.stdout:write("Old password: ") end
        terminal.termctl({echo = false})
        oldpw = io.stdin:read()
        terminal.termctl({echo = true})
        print()
    end
    if not args.q then io.stdout:write("New password: ") end
    terminal.termctl({echo = false})
    local pass1 = io.stdin:read()
    terminal.termctl({echo = true})
    print()
    if not args.q then io.stdout:write("Confirm password: ") end
    terminal.termctl({echo = false})
    local pass2 = io.stdin:read()
    terminal.termctl({echo = true})
    print()
    if oldpw and not usermgr.authenticate(user, oldpw) then
        if not args.q then io.stderr:write("passwd: Incorrect old password.\n") end
        return false
    elseif pass1 == pass2 then
        return usermgr.setPassword(user, pass1, {nextChange = args.n, expirationTime = args.x, expirationWarning = args.w, lockTime = args.i})
    else
        if not args.q then io.stderr:write("passwd: Passwords do not match.\n") end
        return false
    end
end