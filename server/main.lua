-- Blink Companion by ox0n — server-side companion for Blink PC-checks.
-- WORK IN PROGRESS: results and functionality are not guaranteed.
--
-- What this does (server-side ground truth Blink cannot see from the client):
--   * Honeypot events: registers plausible admin/action event names that no
--     legitimate client ever fires. Menus/executors that blindly call server
--     events (or probe dumped event lists) trip them; the invoking resource
--     is recorded via GetInvokingResource().
--   * Resource-stop alerts: logs when watched resources (your anti-cheat)
--     stop/start mid-session.
--   * Session log: join/drop timestamps + configured identifiers, so staff
--     can correlate a server-side incident window with Blink's client-side
--     timeline (Prefetch/BAM/crash-dump times).
--
-- Everything is log-only by default (Config.HoneypotAction = 'log') and
-- event-driven: no tick loops, no per-frame cost. Every handler is fail-soft.

local INCIDENT_FILE = 'incidents.jsonl'

local sessions = {}      -- [tostring(source)] = { joinedAt, name }
local lastHoneypot = {}  -- ["<source>|<event>"] = os.time()
local counts = { honeypots = 0, lastHoneypotAt = 0 }
local SUFFIX = Config.EventSuffix or 'changeme'

local function collectIdentifiers(src)
    local out = {}
    local ok, ids = pcall(GetPlayerIdentifiers, src)
    if not ok or type(ids) ~= 'table' then return out end
    local wanted = {}
    for _, t in ipairs(Config.LogIdentifierTypes or {}) do wanted[t] = true end
    for _, id in ipairs(ids) do
        local kind, value = tostring(id):match('^([^:]+):(.+)$')
        if kind and wanted[kind] then out[kind] = value end
    end
    return out
end

local function sendWebhook(payload)
    if not Config.WebhookUrl or Config.WebhookUrl == '' then return end
    pcall(PerformHttpRequest, Config.WebhookUrl, function() end, 'POST',
        json.encode({
            username = 'Blink Companion',
            embeds = {
                {
                    title = payload.type .. ' — ' .. (payload.severity or 'info'),
                    description = payload.message or '',
                    color = payload.severity == 'high' and 15158332 or 5793266,
                    fields = {
                        { name = 'Player', value = tostring(payload.playerName or '?') .. ' (id ' .. tostring(payload.source) .. ')', inline = true },
                        { name = 'Invoking resource', value = tostring(payload.invokingResource or '-'), inline = true },
                        { name = 'Event', value = tostring(payload.event or '-'), inline = true },
                    },
                    footer = { text = 'Blink Companion by ox0n — evidence for staff review, never an auto-ban' },
                },
            },
        }),
        { ['Content-Type'] = 'application/json' })
end

local function appendIncident(payload)
    payload.ts = os.time()
    payload.resource = GetCurrentResourceName()
    local line = json.encode(payload)
    print(('[blink-companion] %s | %s | player=%s (id %s) resource=%s event=%s'):format(
        payload.severity or 'info', payload.type, payload.playerName or '?',
        tostring(payload.source), tostring(payload.invokingResource or payload.resourceName or '-'),
        tostring(payload.event or '-')))

    pcall(function()
        local existing = LoadResourceFile(GetCurrentResourceName(), INCIDENT_FILE) or ''
        if #existing <= (Config.MaxIncidentFileBytes or 1048576) then
            SaveResourceFile(GetCurrentResourceName(), INCIDENT_FILE, existing .. line .. '\n')
        end
    end)
    sendWebhook(payload)
end

local function takeAction(src, eventName)
    local action = Config.HoneypotAction or 'log'
    if action == 'log' then return end
    if action == 'ban' and type(Config.BanPlayer) == 'function' then
        local ok = pcall(Config.BanPlayer, src, Config.ActionReason)
        if ok then return end
        action = 'kick' -- fall through: custom ban hook failed/missing
    end
    if action == 'kick' then
        pcall(DropPlayer, src, Config.ActionReason)
    end
end

-- ---------------------------------------------------------------- honeypots
local HONEYPOT_BASES = {
    'sysop:grantFunds',
    'sysop:healSelf',
    'sysop:revivePlayer',
    'sysop:spawnVehicle',
    'sysop:setGroup',
    'sysop:addItem',
    'sysop:removeItem',
    'sysop:teleportTo',
    'sysop:freezePlayer',
    'sysop:killPlayer',
}

for _, base in ipairs(HONEYPOT_BASES) do
    local eventName = base .. ':' .. SUFFIX
    RegisterNetEvent(eventName)
    AddEventHandler(eventName, function(...)
        local src = source
        local key = tostring(src) .. '|' .. eventName
        local now = os.time()
        counts.honeypots = counts.honeypots + 1
        counts.lastHoneypotAt = now
        local throttled = (lastHoneypot[key] and (now - lastHoneypot[key]) < (Config.HoneypotThrottleSeconds or 10)) or false
        lastHoneypot[key] = now
        if throttled then return end

        local invoking = nil
        local okInv, res = pcall(GetInvokingResource)
        if okInv then invoking = res end

        appendIncident({
            type = 'honeypot',
            severity = 'high',
            source = src,
            playerName = GetPlayerName(src),
            identifiers = collectIdentifiers(src),
            event = eventName,
            invokingResource = invoking,
            message = 'Honeypot event fired by client (no legitimate resource fires this).',
        })
        takeAction(src, eventName)
    end)
end

-- ------------------------------------------------------------ resource watch
local function isWatched(resourceName)
    for _, name in ipairs(Config.WatchedResources or {}) do
        if name == resourceName then return true end
    end
    return false
end

AddEventHandler('onResourceStop', function(resourceName)
    if not isWatched(resourceName) then return end
    appendIncident({
        type = 'resource_stop',
        severity = 'high',
        resourceName = resourceName,
        message = 'Watched resource stopped. If this was not a planned restart, investigate immediately (cheaters stop anti-cheat resources before screenshares).',
    })
end)

AddEventHandler('onResourceStart', function(resourceName)
    if not isWatched(resourceName) then return end
    appendIncident({
        type = 'resource_start',
        severity = 'info',
        resourceName = resourceName,
        message = 'Watched resource started.',
    })
end)

-- ------------------------------------------------------------------- sessions
AddEventHandler('playerConnecting', function(playerName)
    local src = source
    sessions[tostring(src)] = { joinedAt = os.time(), name = playerName }
    if Config.LogSessions then
        appendIncident({
            type = 'session_join',
            severity = 'info',
            source = src,
            playerName = playerName,
            identifiers = collectIdentifiers(src),
            message = 'Player connecting.',
        })
    end
end)

AddEventHandler('playerDropped', function(reason)
    local src = source
    local session = sessions[tostring(src)]
    sessions[tostring(src)] = nil
    if Config.LogSessions then
        appendIncident({
            type = 'session_drop',
            severity = 'info',
            source = src,
            playerName = session and session.name or GetPlayerName(src),
            identifiers = collectIdentifiers(src),
            durationSeconds = session and (os.time() - session.joinedAt) or nil,
            message = 'Player dropped: ' .. tostring(reason),
        })
    end
end)

-- -------------------------------------------------------------------- status
-- Server-console / ACE-restricted: /blinkstatus (add an ACE: add_ace group.admin blinkcompanion.status allow)
RegisterCommand('blinkstatus', function(src)
    local watched = 0
    for _ in ipairs(Config.WatchedResources or {}) do watched = watched + 1 end
    print(('[blink-companion] honeypots=%d last=%d watchedResources=%d file=%s'):format(
        counts.honeypots, counts.lastHoneypotAt, watched, INCIDENT_FILE))
    if src and src > 0 then
        pcall(TriggerClientEvent, 'chat:addMessage', src, {
            args = { '[blink-companion]', ('honeypots: %d, watched resources: %d'):format(counts.honeypots, watched) },
        })
    end
end, true)

AddEventHandler('onResourceStart', function(resourceName)
    if resourceName ~= GetCurrentResourceName() then return end
    print(('[blink-companion] started (suffix=%s, action=%s, watched=%d). Incidents -> %s + console.'):format(
        SUFFIX, Config.HoneypotAction or 'log', #(Config.WatchedResources or {}), INCIDENT_FILE))
    if SUFFIX == 'change-me-7f3a' then
        print('[blink-companion] WARNING: Config.EventSuffix is still the public default — change it per server (config.lua).')
    end
end)
