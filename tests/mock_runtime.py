"""Mock FiveM runtime tests for Blink Companion (python/lupa).
Loads the real config/framework/main Lua with stubbed FiveM natives and
exercises handlers. Run: pip install lupa && python tests/mock_runtime.py
"""
import os
import sys

from lupa import LuaRuntime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
lua = LuaRuntime(unpack_returned_tuples=True)

events, handlers, files, printed, commands = {}, {}, {}, [], {}


def add_handler(name, fn):
    handlers.setdefault(name, []).append(fn)


lua.globals().RegisterNetEvent = lambda name: events.update({name: True})
lua.globals().AddEventHandler = add_handler
FAIL_SAVES = [False]


def _save_file(res, fname, content):
    if FAIL_SAVES[0]:
        return False
    files.update({fname: content})
    return True


lua.globals().SaveResourceFile = _save_file
lua.globals().LoadResourceFile = lambda res, fname: files.get(fname)
lua.globals().GetCurrentResourceName = lambda: "blink-companion"
NAMES = {21: "Alice", 22: "Alice", 41: "AliceA", 42: "BobB", 43: "AliceA", 51: "Rich",
         52: "LateJoiner", 53: "LateDrop"}
lua.globals().GetPlayerName = lambda src: NAMES.get(src, "TestPlayer") if src else None
_IDS = {
    41: ["license:licA", "discord:111"],
    42: ["license:licB", "discord:222"],
    43: ["license:licA", "discord:111"],
}
lua.globals().GetPlayerIdentifiers = lambda src: lua.table_from(
    _IDS.get(src, ["license:abc123", "discord:999", "steam:1100001", "ip:1.2.3.4"]))
_ENDPOINTS = {21: "192.0.2.55:30120", 22: "192.0.2.55:30120",
              41: "203.0.113.7:30120", 42: "203.0.113.7:30120", 43: "198.51.100.9:30120"}
lua.globals().GetPlayerEndpoint = lambda src: _ENDPOINTS.get(src, "203.0.113.7:30120")
webhook_bodies = []


update_requests = []
timeouts = []


bot_requests = []
bot_replies = []
bot_reply_calls = []
timeout_delays = []


def _capture_webhook(*args):
    url = str(args[0]) if args else ""
    if len(args) > 2 and args[2] == "GET" and "discord.com" in url:
        bot_requests.append(args)
    elif len(args) > 2 and args[2] == "POST" and "discord.com" in url:
        bot_replies.append(args[3])
        bot_reply_calls.append(args)
    elif len(args) > 2 and args[2] == "GET":
        update_requests.append(args)
    elif len(args) > 3:
        webhook_bodies.append(args[3])
lua.globals().GetInvokingResource = lambda: "some-menu-resource"
lua.globals().GetResourceState = lambda name: "stopped"
CONVARS = {}
lua.globals().GetConvar = lambda name, default: CONVARS.get(name, default)
lua.globals().GetEntityType = lambda entity: 2
lua.globals().DropPlayer = lambda src, reason: printed.append(f"KICK {src} {reason}")
lua.globals().RegisterCommand = lambda name, fn, restricted: commands.update({name: fn})
lua.globals().TriggerClientEvent = lambda *a: None
lua.globals().PerformHttpRequest = _capture_webhook
lua.globals().TriggerEvent = lambda *a: printed.append("EVENT " + str(a[0]))
lua.globals().GetResourceMetadata = lambda res, key: "1.6.5"
def _set_timeout(ms, fn):
    timeouts.append(fn)
    timeout_delays.append(ms)


lua.globals().SetTimeout = _set_timeout
lua.globals().ClearTimeout = lambda tid: None


def _json_encode(table):
    import json as _json

    def conv(v):
        if hasattr(v, "items"):
            return {str(k): conv(val) for k, val in v.items()}
        if isinstance(v, (list, tuple)):
            return [conv(x) for x in v]
        return v

    return _json.dumps(conv(table), default=str)


def _json_decode(raw):
    import json as _j

    def conv(v):
        if isinstance(v, dict):
            return lua.table_from({k: conv(x) for k, x in v.items()})
        if isinstance(v, list):
            return lua.table_from([conv(x) for x in v])
        return v

    return conv(_j.loads(raw))


lua.globals()._enc = _json_encode
lua.globals()._dec = _json_decode
lua.execute("json = { encode = _enc, decode = _dec }")
lua.execute("""
_printed = {}
function print(...)
  local parts = {}
  for i = 1, select('#', ...) do parts[#parts+1] = tostring(select(i, ...)) end
  _printed[#_printed+1] = table.concat(parts, ' ')
end
function _printed_text() return table.concat(_printed, '\\n') end
""")

for f in ("config.lua", "server/framework.lua", "server/main.lua"):
    with open(os.path.join(ROOT, *f.split("/")), encoding="utf-8") as fh:
        lua.execute(fh.read())

fails = []


def check(cond, label):
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        fails.append(label)


def content():
    return "\n".join(v for k, v in files.items() if k.startswith("incidents"))


C = lua.globals().Config

# Privacy defaults are opt-in (v1.6.4): assert the shipped posture, then
# explicitly opt in for the rest of the suite (simulating an operator who
# enabled IP/args sharing in convars/config for these checks).
check(C.LogIpAddresses is False and C.DiscordSendIp is False and C.LogHoneypotArgs is False,
      "privacy defaults off (ip local/discord, honeypot args)")
C.LogIpAddresses = True
C.DiscordSendIp = True
C.LogHoneypotArgs = True


def ev(prefix):
    hits = [k for k in events if k.startswith(prefix + ":")]
    assert hits, f"no event for {prefix}"
    return hits[0]


check(lua.globals().BlinkFramework.name == "standalone", "standalone framework detected (no cores present)")
check(ev("economy:adjustBalance") != ev("garage:spawnVehicle"), "per-event hashed suffixes differ")
check(all("blink" not in k.lower() and "sysop" not in k.lower() for k in events), "no branded/obvious event names")

# honeypot (+args capture, invoking resource, identifier filtering)
lua.globals().source = 7
handlers[ev("medical:treatPlayer")][0](42, "someone")
c = content()
check('"type": "honeypot"' in c, "honeypot incident")
check("some-menu-resource" in c, "invoking resource recorded")
check("42" in c and "someone" in c, "args preview logged")
check("1100001" not in c and "1.2.3.4" not in c, "steam/ip filtered")
check('"schema": 2' in c, "schema v2")

# burst (separate player, throttle off, count=3)
C.HoneypotThrottleSeconds = 0
C.HoneypotBurstCount = 3
lua.globals().source = 9
for evname in ("economy:adjustBalance", "garage:spawnVehicle", "jobs:setGrade"):
    handlers[ev(evname)][0]()
check('"type": "honeypot_burst"' in content(), "burst escalates to critical incident")

# money anomaly via QB hook name
lua.globals().source = 7
handlers["QBCore:Server:OnMoneyChange"][0](7, "cash", 300000, "test-reason")
check('"type": "money_anomaly"' in content(), "large money delta logged")
handlers["QBCore:Server:OnMoneyChange"][0](7, "cash", 10, "tip")
check(content().count("money_anomaly") == 1, "small money delta not logged")

# vehicle burst (10 creations)
lua.globals().source = 11
for _ in range(10):
    handlers["entityCreating"][0](1234)
check('"type": "vehicle_burst"' in content(), "vehicle burst logged at threshold")

# sessions: join, duplicate license, rename, drop
lua.globals().source = 21
handlers["playerJoining"][0]()
lua.globals().source = 22
handlers["playerJoining"][0]()
check('"type": "duplicate_session"' in content(), "duplicate license session flagged")
NAMES[22] = "Alice2"
handlers["playerJoining"][0]()
check('"type": "session_rename"' in content(), "rename flagged")
lua.globals().source = 22
handlers["playerDropped"][0]("left")
check('"type": "session_drop"' in content(), "drop logged")

# resource watch loop
C.WatchedResources = lua.table_from({"screenshot-basic"})
lua.globals().Config.WatchedResources = C.WatchedResources
for _ in range(3):
    # Fire ALL handlers like FiveM does (framework.lua registers its own too).
    for _fn in handlers["onResourceStop"]:
        _fn("screenshot-basic")
    for _fn in handlers["onResourceStart"]:
        _fn("screenshot-basic")
check('"type": "resource_stop_loop"' in content(), "stop loop flagged")

# sessionstatus / sessionrecent (generic command names)
check("blinkstatus" not in commands and "blinkrecent" not in commands, "no branded command names")
commands["sessionstatus"](0)
check("framework=standalone" in lua.globals()._printed_text(), "sessionstatus reports framework")
commands["sessionrecent"](0, lua.table_from(["3"]))
check("#" in lua.globals()._printed_text(), "blinkrecent prints incidents")

# alt linkage: licB on licA's IP flags; licA on a fresh IP does not
C.WebhookUrl = "https://discord.test/hook"
lua.globals().source = 41
handlers["playerJoining"][0]()
check(content().count("alt_ip_shared") == 0, "first license on IP does not flag alt")
_join_body = webhook_bodies[-1] if webhook_bodies else ""
check("Player joined" in _join_body, "discord title humanized (Player joined)")
check("License: `licA`" in _join_body, "identifiers formatted with labels/code ticks")
check('"name": "Event"' not in _join_body, "no placeholder Event field on session embed")
lua.globals().source = 42
handlers["playerJoining"][0]()
check(content().count("alt_ip_shared") == 1, "different license on same IP flags alt")
check("licA" in content(), "alt incident names linked license")
check('"ip": "203.0.113.7"' in content(), "incident ip recorded without port")
check(any("203.0.113.7" in (b or "") for b in webhook_bodies), "discord embed includes IP")
check(any("licA" in (b or "") for b in webhook_bodies), "discord embed lists linked license")
lua.globals().source = 43
handlers["playerJoining"][0]()
check(content().count("alt_ip_shared") == 1, "known license on new IP does not flag alt")
handlers["playerDropped"][0]("left")
_drop_body = webhook_bodies[-1] if webhook_bodies else ""
check("Player left" in _drop_body and "Session duration" in _drop_body, "drop embed shows human title + duration")

# economy snapshot: QB-shaped framework stub + oxmysql stub counts
lua.execute("""
exports = setmetatable({}, { __index = function(_, _)
  return setmetatable({}, { __index = function(_, _)
    return function(_self, _a)
      return { Functions = {
        GetPlayer = function(src)
          if _noCitizen then return { PlayerData = { job = { name = 'mechanic' } } } end
          return { PlayerData = {
          money = { cash = 1250, bank = 50000 }, citizenid = 'CIT1',
          job = { name = 'mechanic' }, metadata = { playtime = 190 } } } end,
        HasPermission = function(src, perm) return false end,
      } }
    end
  end })
end })
MySQL = { query = { await = function(sql, p)
  if sql:find('player_vehicles') then return { { c = 4 } } end
  if sql:find('properties') then return { { c = 2 } } end
  return {}
end } }
""")
lua.globals().BlinkFramework.name = "qbcore"
lua.globals().source = 51
handlers["playerJoining"][0]()
check('"Rich"' not in content(), "join incidents queued until player fully loaded")
check("QBCore:Server:OnPlayerLoaded" not in handlers, "no loaded-event handlers (polls only, no net warning)")
timeouts[-1]()  # first economy poll (5s): player object exists -> flush
check('"Rich"' in content() and '"vehiclesOwned": 4' in content(), "poll flush emits queued join with economy snapshot")
check("Player fully connected." in content() and '"fullyConnectedAfterSeconds"' in content(), "join log says fully connected with join duration")
check(any("Time to fully join" in (b or "") for b in webhook_bodies), "discord join embed shows time to fully join")
handlers[ev("medical:treatPlayer")][0]()
c = content()
check('"cash": 1250' in c and '"bank": 50000' in c, "economy cash/bank in incident")
check('"playtimeMinutes": 190' in c, "playtime minutes in incident")
check('"vehiclesOwned": 4' in c and '"propertiesOwned": 2' in c, "DB vehicle/property counts in incident")
check(any("$1,250" in (b or "") and "$50,000" in (b or "") for b in webhook_bodies), "discord embed formats money")
check(any("3h 10m" in (b or "") for b in webhook_bodies), "discord embed humanizes playtime")

# poll fallback: loaded event never fires; player object appears late
lua.globals()._noCitizen = True
lua.globals().source = 52
handlers["playerJoining"][0]()
check('"LateJoiner"' not in content(), "join queued while player object absent")
timeouts[-1]()  # 15s poll: still no citizenid -> stay queued
check('"LateJoiner"' not in content(), "early poll does not flush empty snapshot")
lua.globals()._noCitizen = False
timeouts[-1]()  # 30s poll: citizenid present -> flush with economy
check('"LateJoiner"' in content() and '"vehiclesOwned": 4' in content(), "poll flushes join once player object exists")

# final fallback: object never appears -> last (10m) poll flushes anyway
lua.globals()._noCitizen = True
lua.globals().source = 53
handlers["playerJoining"][0]()
for _ in range(8):
    if '"LateDrop"' in content():
        break
    timeouts[-1]()
check('"LateDrop"' in content(), "10-minute poll flushes even without player object")
lua.globals()._noCitizen = False

# DiscordSendIp=false: local incidents keep ip, webhook bodies do not
C.DiscordSendIp = False
webhook_bodies.clear()
lua.globals().source = 7
handlers[ev("medical:treatPlayer")][0]()
check(any("203.0.113.7" not in (b or "") for b in webhook_bodies), "DiscordSendIp=false omits IP from embeds")
C.DiscordSendIp = True

# trusted downgrade: honeypot from trusted license becomes info severity
C.TrustedIdentifiers = lua.table_from(["license:abc123"])
lua.globals().source = 31
handlers[ev("interaction:giveCash")][0]()
check('"severity": "info"' in content() and content().count('"type": "honeypot"') >= 2, "trusted incident downgraded")

# integration event emitted (generic name)
check(any(p.startswith("EVENT core:securityIncident") for p in printed), "incident event emitted")

# restart-gap self detection: unclean old state -> incident; clean -> none
import json as _json
import time as _time

files["state.json"] = _json.dumps({"startedAt": int(_time.time()) - 3600, "cleanShutdown": True})
for fn in handlers.get("onResourceStart", []):
    try:
        fn("blink-companion")
    except Exception:
        pass
check('"type": "companion_restart_gap"' not in content(), "clean restart does not flag gap")

files["state.json"] = _json.dumps({"startedAt": int(_time.time()) - 3600, "cleanShutdown": False})
for fn in handlers.get("onResourceStart", []):
    try:
        fn("blink-companion")
    except Exception:
        pass
check('"type": "companion_restart_gap"' in content(), "unclean restart gap flagged")

# money spoof guard: client (source=99) naming victim 7 must be ignored
lua.globals().source = 99
before = content().count("money_anomaly")
handlers["QBCore:Server:OnMoneyChange"][0](7, "cash", 999999, "spoofed")
check(content().count("money_anomaly") == before, "spoofed money target ignored")

# update check: schedule on self-start, then drive fake GitHub responses
import json as _json2

for _fn in handlers.get("onResourceStart", []):
    _fn("blink-companion")
check(len(timeouts) >= 1, "update check scheduled on start")
timeouts[-1]()  # checkForUpdates -> PerformHttpRequest GET captured
check(len(update_requests) >= 1 and "BLINK-Companion/releases/latest" in update_requests[-1][0],
      "update check hits GitHub latest endpoint")
update_requests[-1][1](403, "", lua.table_from({}))  # rate limited: silent, no banner
check("UPDATE AVAILABLE" not in lua.globals()._printed_text(), "no banner on HTTP 403")

timeouts[-1]()
update_requests[-1][1](200, _json2.dumps({"tag_name": "v1.4.0"}), lua.table_from({"ETag": '"e1"'}))
check("UPDATE AVAILABLE" not in lua.globals()._printed_text(), "no banner when up to date")

timeouts[-1]()
sent_headers = {str(k): v for k, v in update_requests[-1][4].items()}
check(sent_headers.get("If-None-Match") == '"e1"', "ETag sent on revalidation")
update_requests[-1][1](200, _json2.dumps({"tag_name": "v9.9.9"}), lua.table_from({}))
check("UPDATE AVAILABLE: v9.9.9 (you have v1.6.5)" in lua.globals()._printed_text(), "banner printed for newer release")
check("started v1.6.5" in lua.globals()._printed_text(), "startup banner uses fxmanifest version (not hardcoded)")

timeouts[-1]()
update_requests[-1][1](200, "not-json{{{", lua.table_from({}))  # malformed body: no error (would raise here)
check(True, "malformed update response tolerated")

commands["sessionstatus"](0)
check("update=v9.9.9 AVAILABLE" in lua.globals()._printed_text(), "sessionstatus reports available update")

# discord bot bridge: poll -> authorized commands only, chronological, replies
C.DiscordBotToken = "test-token"
C.DiscordCommandChannelId = "12345"
C.DiscordAllowedUserIds = lua.table_from(["42"])
for _fn in handlers.get("onResourceStart", []):
    _fn("blink-companion")  # schedules update check + bot poll (8s)
timeouts[-1]()  # bot poll fires (scheduled after update check)
check(len(bot_requests) >= 1 and "/channels/12345/messages" in bot_requests[-1][0], "bot polls configured channel")
_msgs = [
    {"id": "1002", "content": "!status", "author": {"id": "99", "bot": False}, "member": {"roles": []}},
    {"id": "1001", "content": "!help", "author": {"id": "42", "bot": False}, "member": {"roles": []}},
]
bot_requests[-1][1](200, _json2.dumps(_msgs), lua.table_from({}))
check(len(bot_replies) == 0, "first sync establishes cursor without replaying historical commands")

timeouts[-1]()  # next poll preserves cursor
check("after=1002" in bot_requests[-1][0], "poll cursor advances past newest message")
bot_requests[-1][1](200, _json2.dumps([
    {"id": "1003", "content": "!player Rich", "author": {"id": "42", "bot": False}, "member": {"roles": []}},
    {"id": "1001", "content": "!help", "author": {"id": "42", "bot": False}, "member": {"roles": []}},
]), lua.table_from({}))
check(any("Rich" in str(b) and "$1,250" in str(b) for b in bot_replies), "!player reply carries economy snapshot")
check(len(bot_replies) == 2, "only allowlisted user's new command answered (1001 was pre-cursor)")

# delivery failure counting: fail the last reply's HTTP callback, then !status shows it
bot_reply_calls[-1][1](500)
timeouts[-1]()
bot_requests[-1][1](200, _json2.dumps([
    {"id": "1004", "content": "!status", "author": {"id": "42", "bot": False}, "member": {"roles": []}},
]), lua.table_from({}))
check(any("Bot delivery failures" in str(b) and "1" in str(b) for b in bot_replies), "delivery failure counted in status")

# 429 backoff honors Retry-After
timeouts[-1]()
bot_requests[-1][1](429, "", lua.table_from({"Retry-After": "7"}))
check(timeout_delays[-1] == 7000, "429 honours Retry-After delay")

C.DiscordAllowedUserIds = lua.table_from({})
_n_replies = len(bot_replies)
timeouts[-1]()
bot_requests[-1][1](200, _json2.dumps([
    {"id": "1005", "content": "!status", "author": {"id": "42", "bot": False}, "member": {"roles": []}},
]), lua.table_from({}))
check(len(bot_replies) == _n_replies, "empty allowlist fails closed (nobody authorized)")

C.DiscordAllowedUserIds = lua.table_from(["42"])
timeouts[-1]()
bot_requests[-1][1](200, _json2.dumps([
    {"id": "1006", "content": "!status", "author": {"id": "42", "bot": True}, "member": {"roles": []}},
]), lua.table_from({}))
check(len(bot_replies) == _n_replies, "bot's own messages ignored")

# persistence: rotation caps each part, failed saves queue + flush, oversize alone, midnight, purge
import datetime as _dt

lua.globals().BlinkFramework.name = "standalone"  # joins flush immediately again

C.MaxIncidentFileBytes = 550
commands["sessionpurge"](0)  # clean slate: pre-existing part1 predates the 550 cap
lua.globals().source = 91
handlers["playerJoining"][0]()
lua.globals().source = 92
handlers["playerJoining"][0]()
lua.globals().source = 93
handlers["playerJoining"][0]()
_today = _dt.datetime.utcnow().strftime("%Y-%m-%d")
_today_parts = {k: v for k, v in files.items() if _today in k}
check(len(_today_parts) >= 2, "incident rotation created multiple parts")
check(all(len(v.encode()) <= 550 or v.count("\n") <= 1 for v in _today_parts.values()),
      "multi-line parts respect the byte cap (single oversized records may exceed alone)")

FAIL_SAVES[0] = True
lua.globals().source = 94
handlers["playerJoining"][0]()
commands["sessionstatus"](0)
import re as _re
check(_re.search(r"pending=[1-9]", lua.globals()._printed_text()) is not None, "failed save queues as pending (visible in status)")
FAIL_SAVES[0] = False
lua.globals().source = 95
handlers["playerJoining"][0]()
check('"source": 91' in content() or '"source": 94' in content(), "pending incident flushed after save recovery")

C.MaxIncidentFileBytes = 100
lua.globals().source = 96
handlers["playerJoining"][0]()
_oversize = [len(v.encode()) for k, v in files.items() if _today in k and len(v.encode()) > 100]
check(len(_oversize) >= 1, "oversized single record written alone beyond cap")

lua.execute("""
_origDate = os.date
os.date = function(f, t)
  if f and f:find('%%Y') then return '2027-01-01' end
  return _origDate(f, t)
end
""")
lua.globals().source = 97
handlers["playerJoining"][0]()
check(any(k.startswith("incidents-2027-01-01") for k in files), "midnight rollover starts a new daily file")
lua.execute("os.date = _origDate")

commands["sessionpurge"](0)
check(all(v == "" for k, v in files.items() if _today in k), "sessionpurge truncates today's parts")

# convar secrets: overrides win over config; config-sourced secrets warn at startup
CONVARS["blink_discord_bot_token"] = "convar-token-123"
CONVARS["blink_discord_allowed_users"] = "42, 43"
with open(os.path.join(ROOT, "config.lua"), encoding="utf-8") as fh:
    lua.execute(fh.read())
check(lua.globals().Config.DiscordBotToken == "convar-token-123", "convar overrides bot token from config")
check(lua.globals().Config.DiscordAllowedUserIds[1] == "42" and lua.globals().Config.DiscordAllowedUserIds[2] == "43",
      "convar list parses into allowed users")
CONVARS.clear()
with open(os.path.join(ROOT, "config.lua"), encoding="utf-8") as fh:
    lua.execute(fh.read())
check(lua.globals().Config.DiscordBotToken is None and lua.globals().Config.WebhookUrl is None,
      "no config.lua fallback secrets (convar-only)")
check("Prefer the blink_discord_bot_token convar" not in lua.globals()._printed_text(), "no config-secret warning machinery")

# bot poll watchdog: a hung request (callback never fires) must not stall polling
lua.globals().Config.DiscordBotToken = "test-token"  # convar section above cleared it
lua.globals().Config.DiscordCommandChannelId = "12345"
for _fn in handlers.get("onResourceStart", []):
    _fn("blink-companion")  # schedules update check, then bot poll last
_nreq = len(bot_requests)
timeouts[-1]()  # start a poll; withhold its callback
check(len(bot_requests) == _nreq + 1, "poll issued before watchdog test")
timeouts[-1]()  # watchdog fires for the hung poll -> reschedules
timeouts[-1]()  # rescheduled poll runs -> new request captured
check(len(bot_requests) == _nreq + 2, "watchdog resumes polling after hung request")

print("incident lines:", content().count("\n"))
print("\nRESULT:", "ALL PASS" if not fails else f"{len(fails)} FAILURES: {fails}")
sys.exit(1 if fails else 0)
