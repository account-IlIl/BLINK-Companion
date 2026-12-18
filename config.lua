Config = {}

-- Blink Companion by ox0n — configuration.
-- WORK IN PROGRESS: results and functionality are not guaranteed. Treat
-- incidents as leads to corroborate, never proof on their own.
-- This resource is LOG-ONLY by default: it records incidents for staff
-- review and never kicks or bans anybody on its own. Actions below are
-- opt-in and off unless you explicitly enable them.

-- Random-ish suffix appended to every honeypot event name. CHANGE THIS per
-- server (longer = cheats that dump the resource have more to fingerprint,
-- and other servers' bypass lists won't match yours). 8-16 chars, [a-z0-9].
Config.EventSuffix = 'change-me-7f3a'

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

-- Also write session join/drop records (not just honeypots)?
Config.LogSessions = true

-- Discord webhook URL for incident alerts. Empty = off (recommended default;
-- incidents are always logged to the server console and incidents.jsonl).
Config.WebhookUrl = ''

-- Cap for incidents.jsonl appends: once the file passes this size (bytes),
-- new incidents still go to console/webhook but stop appending to the file
-- so a spammy problem can't grow it forever. Rotate/delete manually.
Config.MaxIncidentFileBytes = 1048576

Config.Debug = false
