Config = {}

-- Blink Companion by ox0n — configuration.
-- WORK IN PROGRESS: results and functionality are not guaranteed. Treat
-- incidents as leads to corroborate, never proof on their own.
-- This resource is LOG-ONLY by default: it records incidents for staff
-- review and never kicks or bans anybody on its own. Actions below are
-- opt-in and off unless you explicitly enable them.

-- Honeypot event-name suffix: CONVAR-ONLY (see bottom of this file).
-- Set blink_event_suffix in your private server.cfg to pin stable names,
-- or leave it unset and AutoRandomizeSuffix generates a fresh master
-- suffix on every start (recommended — dumped names expire at restart).
Config.AutoRandomizeSuffix = true

-- Name of the internal server event incidents are re-emitted on for other
-- resources. Deliberately generic: this name is documented for integrators,
-- keep it unbranded.
Config.IncidentEventName = 'core:securityIncident'

-- Log a honeypot hit at most once per player+event per this many seconds
-- (menus often fire the same event in a loop). Incident is still counted.
Config.HoneypotThrottleSeconds = 10

-- Action taken on a honeypot trigger: 'log' (default), 'kick', or 'ban'.
-- 'ban' only works if your ban system exposes a server function called
-- Config.BanPlayer(source, reason) — see server/main.lua. Without it, 'ban'
-- degrades to 'kick'.
Config.HoneypotAction = 'log'

-- Optional kick/ban reason shown to the player.
Config.ActionReason = 'Blink Companion: suspicious event flagged for staff review.'

-- Resources whose stop/start should be alerted on (anti-cheat resources are
-- the classic target: cheaters stop them before screenshares). Add your
-- anti-cheat and any critical protection resources here.
Config.WatchedResources = {
    -- 'your-anticheat-resource',
    -- 'screenshot-basic',
}

-- Identifiers written to incidents.jsonl / webhook on session events.
-- Keep this minimal: 'license' + 'discord' is enough to correlate with a
-- Blink client-side scan. Remove entries you don't need.
Config.LogIdentifierTypes = { 'license', 'discord' }

-- Player IP addresses: OPT-IN. When true, IPs are recorded in local
-- incidents (the server already sees these via txAdmin; this just records
-- them alongside). Default OFF — enable deliberately.
Config.LogIpAddresses = false

-- Economy snapshot in incidents/Discord embeds: cash, bank and playtime
-- from the live framework player object, plus owned vehicles/properties
-- counts fetched once per session via oxmysql when available (tables:
-- player_vehicles/properties for QB/Qbox, owned_vehicles for ESX). All of
-- it fails soft to "unknown" without the framework/DB. Money figures in
-- Discord embeds are staff-visible data — keep the channel private.
Config.EconomyInLogs = true
Config.EconomyDbLookup = true

-- Also include the IP in Discord webhook/bot embeds. OPT-IN (default off):
-- IPs are personal data — only enable with a private, staff-only channel.
Config.DiscordSendIp = false

-- Alt-account linkage: flag when a license connects from an IP (or Discord
-- id) previously tied to a DIFFERENT license. Tracked internally even if
-- 'license' is excluded from logged identifiers above.
Config.AltDetection = true

-- Also write session join/drop records (not just honeypots)?
Config.LogSessions = true

-- Discord webhook URL for incident alerts: CONVAR-ONLY (see bottom of
-- this file; unset = off, incidents still go to console + files).
-- Role to @mention on critical incidents (role id, empty = nobody).
Config.WebhookMentionRoleId = ''

-- Remote staff commands via a Discord BOT (webhooks cannot receive
-- commands). Create a bot in the Discord Developer Portal (Application →
-- Bot → Reset Token), invite it to your server with View Channel + Send
-- Messages on ONE private staff channel. Token + allowlists are
-- CONVAR-ONLY (see bottom of this file); the channel id is not a
-- credential and stays here.
-- Commands: !status !recent [n] [type] !player <id|name> !players !help
Config.DiscordCommandChannelId = ''
Config.DiscordCommandPrefix = '!'
Config.DiscordBotPollSeconds = 10

-- Incident archive sizing: each daily part file is capped at
-- MaxIncidentFileBytes (checked BEFORE writing, newline included — a part
-- never exceeds the cap except a single oversized record written alone).
-- Full parts rotate to numbered siblings (incidents-YYYY-MM-DD.2.jsonl …)
-- up to MaxIncidentPartsPerDay, and never beyond IncidentRetentionBytes
-- total per day; when full, the oldest part is truncated and reused so
-- the archive stays bounded and the newest evidence survives. Failed
-- writes queue in memory (see /sessionstatus storage counters).
Config.MaxIncidentFileBytes = 1048576
Config.MaxIncidentPartsPerDay = 5
Config.IncidentRetentionBytes = 5242880

-- ---------------------------------------------------------------------------
-- v1.1.0 detection tuning (all detections are log-only incidents unless
-- Config.HoneypotAction above says otherwise; trusted staff are downgraded).

-- Server label written into every incident (helps when correlating logs
-- from multiple servers). Free text.
Config.ServerName = 'FiveM server'

-- Fallback version if fxmanifest metadata is unavailable. Keep in sync with
-- fxmanifest.lua (the manifest version is the source of truth when present).
Config.Version = '1.6.4'

-- Startup update check: on resource start, asks GitHub for the latest
-- BLINK-Companion release (ETag-cached in state.json) and prints a banner
-- in the server console if you're behind. One cheap request per restart.
Config.UpdateCheck = true

-- Log the (truncated) arguments a honeypot was fired with (local incident
-- file + server event). OPT-IN (default off); values are capped.
Config.LogHoneypotArgs = false

-- Also include those arguments in Discord webhook embeds. Separate gate
-- from LogHoneypotArgs (default off).
Config.WebhookSendArgs = false

-- Burst escalation: this many honeypot hits from one player inside the
-- window escalates the incident to critical severity.
Config.HoneypotBurstCount = 5
Config.HoneypotBurstWindowSeconds = 60

-- Vehicle-creation burst (entityCreating, vehicles only, player-created):
-- >= VehicleBurstThreshold creations inside the window logs an incident
-- (spawn-menu shape). Ambient/server-created vehicles are ignored.
Config.VehicleBurstThreshold = 10
Config.VehicleBurstWindowSeconds = 60

-- Money anomalies (QBCore/Qbox 'OnMoneyChange' hook; ESX has no equivalent
-- core event, so this is inert there). A single positive delta at/above
-- LargeMoneyDelta, or a positive window sum at/above MoneyWindowThreshold,
-- logs an incident. Set either to 0 to disable that check.
Config.LargeMoneyDelta = 250000
Config.MoneyWindowThreshold = 1000000
Config.MoneyWindowSeconds = 60

-- Session anomalies:
--  * same primary identifier connected from two player ids at once, and
--  * >= ReconnectLoopCount joins for one identifier inside the window.
Config.DuplicateSessionCheck = true
Config.ReconnectLoopCount = 5
Config.ReconnectLoopWindowSeconds = 300

-- Resources/functions trusted to fire events without suspicion. If the
-- invoking resource is listed here, honeypot severity drops to info.
-- Also: players whose framework group appears in TrustedGroups (or whose
-- configured identifiers match TrustedIdentifiers) are downgraded the same
-- way for honeypot/money incidents. Staff accounts still get logged at info.
Config.TrustedResources = {}
Config.TrustedGroups = { 'god', 'admin', 'superadmin' }
-- TrustedIdentifiers are CONVAR-ONLY (blink_trusted_identifiers, see bottom).

-- Watch stops of resources whose name matches these plain substrings, even
-- if not listed in WatchedResources (logged at info). Catches anti-cheat
-- resources you forgot to list. Set to {} to disable.
Config.WatchNamePatterns = { 'anticheat', 'anti-cheat', 'ac-resource' }

-- Also emit every incident as a server event other resources can consume:
--   RegisterNetEvent/AddEventHandler('blink-companion:incident', function(payload) ... end)
Config.EmitIncidentEvent = true

Config.Debug = false

-- ---------------------------------------------------------------------------
-- Secrets are CONVAR-ONLY. There are deliberately no config.lua fallbacks:
-- config.lua can be pulled by resource dumpers/exploits in other resources
-- or host-panel leaks, so treat anything in this file as potentially
-- public. Add these to a private server.cfg (never committed, `set` — not
-- `setr` — so they are server-only and never replicated to clients):
--   set blink_discord_bot_token "MT..."
--   set blink_discord_webhook "https://discord.com/api/webhooks/..."
--   set blink_event_suffix "your-random-suffix"
--   set blink_trusted_identifiers "license:aaa,license:bbb"
--   set blink_discord_allowed_users "111,222"
--   set blink_discord_allowed_roles "333"
-- Unset convars simply leave the matching feature off (webhook/bot) or
-- empty (allowlists fail closed). See README "Secrets & config exposure".

local function _convar(name)
    local v = GetConvar(name, '')
    if v and v ~= '' then return v end
    return nil
end

local function _convarList(name)
    local v = _convar(name)
    if not v then return nil end
    local out = {}
    for item in v:gmatch('[^,]+') do
        local trimmed = item:gsub('^%s+', ''):gsub('%s+$', '')
        if trimmed ~= '' then out[#out + 1] = trimmed end
    end
    return #out > 0 and out or nil
end

local function _applyConvar(configKey, convarName, list)
    local override = list and _convarList(convarName) or _convar(convarName)
    if override then
        Config[configKey] = override
    end
end

_applyConvar('DiscordBotToken', 'blink_discord_bot_token', false)
_applyConvar('WebhookUrl', 'blink_discord_webhook', false)
_applyConvar('EventSuffix', 'blink_event_suffix', false)
_applyConvar('TrustedIdentifiers', 'blink_trusted_identifiers', true)
_applyConvar('DiscordAllowedUserIds', 'blink_discord_allowed_users', true)
_applyConvar('DiscordAllowedRoleIds', 'blink_discord_allowed_roles', true)
