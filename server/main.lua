-- Blink Companion by ox0n — server-side companion for Blink PC-checks.
-- WORK IN PROGRESS: results and functionality are not guaranteed.
--
-- Server-side ground truth Blink cannot see from the client:
--   * Honeypot events: plausible admin/action event names no legitimate
--     client fires (per-server suffix). Hits record player, framework info,
--     identifiers, arguments and the invoking resource. Burst hits escalate.
--   * Economy anomalies: large/windowed positive money deltas via the
--     QBCore/Qbox money-change hook (inert without those frameworks).
--   * Vehicle-creation bursts: spawn-menu shape via entityCreating.
--   * Resource lifecycle: watched-resource (anti-cheat) stop/start/loop
--     alerts, plus name-pattern watches for resources you forgot to list.
--   * Session intelligence: join/drop, duplicate-identifier sessions,
--     reconnect loops, identifier renames — timestamps correlate with
--     Blink's client-side timeline.
--
-- Everything is log-only by default (Config.HoneypotAction = 'log'),
-- event-driven with lazy window pruning (no tick loops), framework-optional
-- (standalone works), and fail-soft per handler.

local RESOURCE_STARTED_AT = os.time()

local function randHex(n)
    local chars = '0123456789abcdef'
    local out = ''
    for _ = 1, n do
        local idx = math.random(1, 16)
        out = out .. chars:sub(idx, idx)
    end
    return out
end

math.randomseed(((os.time() % 1000003) * 7919 + math.floor(os.clock() * 1000) % 100000) % 2147483647)
local INSTANCE_ID = randHex(16)

local SUFFIX = Config.EventSuffix or 'changeme'
local suffixAutoRandomized = false
if (SUFFIX == 'changeme' or SUFFIX == 'change-me-7f3a') and Config.AutoRandomizeSuffix ~= false then
    -- Fresh master suffix every start: dumped event names from a previous
    -- session (or another server) never match this run.
    local seed = ((os.time() % 1000003) * 7919 + math.floor((os.clock() % 1) * 100000)) % 2147483647
    math.randomseed(seed)
    local hex = '0123456789abcdef'
    local gen = ''
    for _ = 1, 12 do
        local idx = math.random(1, 16)
        gen = gen .. hex:sub(idx, idx)
    end
    SUFFIX = gen
    suffixAutoRandomized = true
end

-- Per-event hash suffix (djb2 over base+master): every honeypot name looks
-- like an unrelated gameplay event, none share a fingerprintable suffix.
local function eventHash(base)
    local h = 5381
    local s = base .. ':' .. SUFFIX
    for i = 1, #s do h = ((h * 33) + string.byte(s, i)) % 16777216 end
    return ('%06x'):format(h)
end

local sessions = {}          -- [tostring(source)] = { joinedAt, name, license }
local lastHoneypot = {}      -- ["<source>|<event>"] = os.time()
local honeypotHits = {}      -- [tostring(source)] = {{t=,},...}
local burstLoggedAt = {}     -- [tostring(source)] = os.time()
local moneyWindows = {}      -- [tostring(source)] = {{t=, v=amount},...}
local moneyLoggedAt = {}     -- [tostring(source).."|single"|"window"] = os.time()
local vehicleWindows = {}    -- [tostring(source)] = {{t=,},...}
local vehicleLoggedAt = {}   -- [tostring(source)] = os.time()
local licenseToSource = {}   -- license value -> tostring(source)
local lastNameByLicense = {} -- license value -> player name
local joinTimes = {}         -- license value -> {{t=,},...}
local reconnectLoggedAt = {} -- license value -> os.time()
local licenseMetaCount = 0   -- bounded-history guard (see playerConnecting)
local ipLicenses = {}        -- ip -> { [license] = { lastSeen, name } }
local discordLicenses = {}   -- discord id value -> { [license] = true }
local ipMetaCount = 0        -- bounded-history guard for the ip maps
local watchedStartedAt = {}  -- resource name -> os.time()
local watchedStopTimes = {}  -- resource name -> {{t=,},...}
local stoppedResources = {}  -- resource name -> true

local seq = 0
local ring = {} -- last 100 incident payloads for /blinkrecent
local counts = { total = 0 }

-- --------------------------------------------------------------------- util
local function truncate(s, maxLen)
    s = tostring(s)
    if #s <= maxLen then return s end
    return s:sub(1, maxLen - 3) .. '...'
end

local function incidentFileName()
    return ('incidents-%s.jsonl'):format(os.date('!%Y-%m-%d'))
end

-- typesOverride: internal tracking (duplicate-session detection) uses the
-- license identifier regardless of what is written to logs, so owners who
-- exclude 'license' from Config.LogIdentifierTypes keep the detection
-- without logging the value.
local function collectIdentifiers(src, typesOverride)
    local out = {}
    local ok, ids = pcall(GetPlayerIdentifiers, src)
    if not ok or type(ids) ~= 'table' then return out end
    local wanted = {}
    for _, t in ipairs(typesOverride or Config.LogIdentifierTypes or {}) do wanted[t] = true end
    for _, id in ipairs(ids) do
        local kind, value = tostring(id):match('^([^:]+):(.+)$')
        if kind and wanted[kind] then out[kind] = value end
    end
    return out
end

local function getPlayerIp(src)
    local ok, endpoint = pcall(GetPlayerEndpoint, src)
    if not ok or not endpoint then return nil end
    endpoint = tostring(endpoint)
    -- Strip the port: "1.2.3.4:30120" (or "[ipv6]:30120") -> address only.
    local ip = endpoint:match('^(.*):%d+$')
    return ip or endpoint
end

local function logsLicenseId()
    for _, t in ipairs(Config.LogIdentifierTypes or {}) do
        if t == 'license' then return true end
    end
    return false
end

local function isTrusted(payload)
    if payload.invokingResource then
        for _, name in ipairs(Config.TrustedResources or {}) do
            if name == payload.invokingResource then return true end
        end
    end
    if payload.frameworkGroup then
        for _, g in ipairs(Config.TrustedGroups or {}) do
            if g == payload.frameworkGroup then return true end
        end
    end
    if type(payload.identifiers) == 'table' then
        for kind, value in pairs(payload.identifiers) do
            for _, trusted in ipairs(Config.TrustedIdentifiers or {}) do
                if trusted == (kind .. ':' .. value) then return true end
            end
        end
    end
    return false
end

local DOWNGRADE = { critical = 'medium', high = 'info', medium = 'info' }

-- Append {t=now, v=value} to a per-key time queue, prune outside the window,
-- return the queue. Lazy pruning only runs when the key is touched. The hard
-- cap keeps a client spamming an event from growing the queue without bound
-- inside the window.
local function pushWindow(map, key, value, now, windowSeconds)
    local q = map[key]
    if not q then q = {} map[key] = q end
    q[#q + 1] = { t = now, v = value }
    while q[1] and (now - q[1].t) > windowSeconds do table.remove(q, 1) end
    while #q > 500 do table.remove(q, 1) end
    return q
end

-- Strip control bytes (newlines etc.) from anything player-controlled going
-- to the console, so a crafted player name cannot forge log lines.
local function cleanText(s)
    return (tostring(s):gsub('[%z\1-\31\127]', '?'))
end

local function windowSum(q)
    local sum = 0
    for _, e in ipairs(q) do sum = sum + (e.v or 0) end
    return sum
end

local function serializeArgs(args)
    local parts = {}
    for i = 1, math.min(#args, 4) do
        local v = args[i]
        local tv = type(v)
        if tv == 'table' then
            parts[#parts + 1] = '<table>'
        elseif tv == 'string' then
            parts[#parts + 1] = truncate(v, 60)
        else
            parts[#parts + 1] = tostring(v)
        end
    end
    return truncate(table.concat(parts, ', '), 220)
end

-- ------------------------------------------------------------------- output
local WEBHOOK_COLORS = { info = 5793266, medium = 16098851, high = 15158332, critical = 10038562 }
local SEVERITY_EMOJI = { info = '🔵', medium = '🟠', high = '🔴', critical = '🚨' }
local TYPE_TITLES = {
    honeypot = 'Honeypot triggered',
    honeypot_burst = 'Honeypot burst',
    money_anomaly = 'Money anomaly',
    vehicle_burst = 'Vehicle spawn burst',
    resource_stop = 'Resource stopped',
    resource_start = 'Resource started',
    resource_stop_loop = 'Resource stop-start loop',
    duplicate_session = 'Duplicate session',
    reconnect_loop = 'Reconnect loop',
    session_rename = 'License name changed',
    session_join = 'Player joined',
    session_drop = 'Player left',
    alt_ip_shared = 'Possible alt — shared IP',
    alt_discord_shared = 'Possible alt — shared Discord',
    companion_restart_gap = 'Companion restarted unexpectedly',
}

local function humanTitle(payload)
    local title = TYPE_TITLES[payload.type]
    if not title then
        title = tostring(payload.type or 'incident'):gsub('_', ' ')
        title = title:sub(1, 1):upper() .. title:sub(2)
    end
    return (SEVERITY_EMOJI[payload.severity] or '🔵') .. ' ' .. title
end

local function formatMoney(n)
    local v = math.floor(tonumber(n) or 0)
    local s = tostring(math.abs(v))
    local out = ''
    while #s > 3 do
        out = ',' .. s:sub(-3) .. out
        s = s:sub(1, -4)
    end
    return (v < 0 and '-$' or '$') .. s .. out
end

local function formatDuration(sec)
    sec = math.floor(tonumber(sec) or 0)
    if sec < 60 then return sec .. 's' end
    local m = math.floor(sec / 60)
    if m < 60 then return m .. 'm ' .. (sec % 60) .. 's' end
    return math.floor(m / 60) .. 'h ' .. (m % 60) .. 'm'
end

local function formatIdentifiers(identifiers)
    if type(identifiers) ~= 'table' then return nil end
    local order = { 'license', 'discord', 'steam', 'fivem', 'xbl', 'live' }
    local lines, seen = {}, {}
    local function line(kind)
        local v = identifiers[kind]
        if v then
            seen[kind] = true
            lines[#lines + 1] = ('%s: `%s`'):format(kind:sub(1, 1):upper() .. kind:sub(2), cleanText(tostring(v)):gsub('`', "'"))
        end
    end
    for _, kind in ipairs(order) do line(kind) end
    for kind in pairs(identifiers) do
        if not seen[kind] then line(kind) end
    end
    if #lines == 0 then return nil end
    return truncate(table.concat(lines, '\n'), 400)
end

local function addField(fields, name, value, inline)
    if value and value ~= '' and value ~= '-' then
        fields[#fields + 1] = { name = name, value = truncate(value, 400), inline = inline or false }
    end
end

local function sendWebhook(payload)
    if not Config.WebhookUrl or Config.WebhookUrl == '' then return end
    local fields = {}
    if payload.playerName or payload.source then
        addField(fields, 'Player', cleanText(payload.playerName or '?') .. '\nID: ' .. tostring(payload.source), true)
    end
    if payload.framework and payload.framework ~= 'standalone' then
        local fw = payload.framework
        if payload.job then fw = fw .. ' · job: ' .. cleanText(payload.job) end
        if payload.frameworkGroup then fw = fw .. ' · group: ' .. cleanText(payload.frameworkGroup) end
        addField(fields, 'Framework', fw, true)
    end
    if payload.ip and Config.DiscordSendIp then
        addField(fields, 'IP address', payload.ip, true)
    end
    if payload.cash ~= nil then addField(fields, 'Cash', formatMoney(payload.cash), true) end
    if payload.bank ~= nil then addField(fields, 'Bank', formatMoney(payload.bank), true) end
    if payload.playtimeMinutes ~= nil then addField(fields, 'Playtime', formatDuration(payload.playtimeMinutes * 60), true) end
    if payload.vehiclesOwned ~= nil then addField(fields, 'Vehicles owned', tostring(payload.vehiclesOwned), true) end
    if payload.propertiesOwned ~= nil then addField(fields, 'Properties owned', tostring(payload.propertiesOwned), true) end
    addField(fields, 'Identifiers', formatIdentifiers(payload.identifiers), false)
    addField(fields, 'Invoking resource', payload.invokingResource and cleanText(payload.invokingResource) or nil, true)
    if payload.resourceName and not payload.invokingResource then
        addField(fields, 'Resource', cleanText(payload.resourceName), true)
    end
    addField(fields, 'Event', payload.event and cleanText(payload.event) or nil, true)
    if Config.WebhookSendArgs then
        addField(fields, 'Arguments', payload.argsPreview and cleanText(payload.argsPreview) or nil, false)
    end
    if payload.durationSeconds then
        addField(fields, 'Session duration', formatDuration(payload.durationSeconds), true)
    end
    if payload.fullyConnectedAfterSeconds ~= nil then
        addField(fields, 'Time to fully join', formatDuration(payload.fullyConnectedAfterSeconds), true)
    end
    if payload.amount then
        addField(fields, 'Amount', ('+%s %s'):format(tostring(payload.amount), cleanText(payload.moneyType or '')), true)
    end
    if payload.reason then
        addField(fields, 'Reason', cleanText(payload.reason), true)
    end
    if payload.creationsInWindow then
        addField(fields, 'Vehicles created', tostring(payload.creationsInWindow) .. ' in window', true)
    end
    if payload.hitsInWindow then
        addField(fields, 'Honeypot hits', tostring(payload.hitsInWindow) .. ' in window', true)
    end
    if payload.joinsInWindow then
        addField(fields, 'Joins in window', tostring(payload.joinsInWindow), true)
    end
    if payload.otherSource then
        addField(fields, 'Also connected as', 'ID ' .. tostring(payload.otherSource), true)
    end
    if payload.previousName then
        addField(fields, 'Previous name', cleanText(payload.previousName), true)
    end
    if payload.uptimeSeconds then
        addField(fields, 'Resource uptime', formatDuration(payload.uptimeSeconds), true)
    end
    if payload.stopsInWindow then
        addField(fields, 'Stops in window', tostring(payload.stopsInWindow), true)
    end
    if payload.gapSeconds then
        addField(fields, 'Gap since last run', formatDuration(payload.gapSeconds), true)
    end
    if type(payload.otherNames) == 'table' and #payload.otherNames > 0 then
        local names = {}
        for _, n in ipairs(payload.otherNames) do names[#names + 1] = cleanText(n) end
        addField(fields, 'Linked player names', table.concat(names, ', '), false)
    end
    if type(payload.otherLicenses) == 'table' and #payload.otherLicenses > 0 then
        local lics = {}
        for _, l in ipairs(payload.otherLicenses) do lics[#lics + 1] = ('`%s`'):format(cleanText(l):gsub('`', "'")) end
        addField(fields, 'Linked licenses (alts)', table.concat(lics, ', '), false)
    end
    local content = nil
    if payload.severity == 'critical' and Config.WebhookMentionRoleId and Config.WebhookMentionRoleId ~= '' then
        content = ('<@&%s>'):format(Config.WebhookMentionRoleId)
    end
    local description = payload.message and cleanText(payload.message) or ''
    local body = {
        username = 'Blink Companion',
        embeds = {
            {
                title = truncate(humanTitle(payload), 120),
                description = truncate(description, 900),
                color = WEBHOOK_COLORS[payload.severity] or WEBHOOK_COLORS.info,
                fields = fields,
                timestamp = payload.tsIso or nil,
                footer = { text = ('Blink Companion by ox0n · %s · WIP — results not guaranteed'):format(
                    cleanText(Config.ServerName or 'FiveM server'), payload.tsIso or '') },
            },
        },
    }
    if content then body.content = content end
    -- Encode INSIDE the pcall: pcall evaluates its arguments first, so an
    -- encoding failure there would otherwise escape.
    pcall(function()
        PerformHttpRequest(Config.WebhookUrl, function() end, 'POST',
            json.encode(body), { ['Content-Type'] = 'application/json' })
    end)
end

-- ------------------------------------------------------- economy snapshot
local function fetchDbCount(sql, param)
    if not Config.EconomyDbLookup then return nil end
    if not MySQL or not MySQL.query then return nil end
    local ok, res = pcall(function() return MySQL.query.await(sql, { param }) end)
    if not ok or type(res) ~= 'table' or #res == 0 then return nil end
    return tonumber(res[1].c)
end

local function refreshEconomySnapshot(src)
    local session = sessions[tostring(src)]
    if not session then return end
    local econ = nil
    if BlinkFramework and BlinkFramework.getEconomy then
        local ok, result = pcall(BlinkFramework.getEconomy, src)
        if ok then econ = result end
    end
    session.economy = econ
    if econ and econ.citizenid then
        if econ.framework == 'esx' then
            econ.vehiclesOwned = fetchDbCount(
                'SELECT COUNT(*) AS c FROM owned_vehicles WHERE owner = ?', econ.citizenid)
        else
            econ.vehiclesOwned = fetchDbCount(
                'SELECT COUNT(*) AS c FROM player_vehicles WHERE citizenid = ?', econ.citizenid)
            econ.propertiesOwned = fetchDbCount(
                'SELECT COUNT(*) AS c FROM properties WHERE owner = ?', econ.citizenid)
        end
    end
end

-- ------------------------------------------------------- incident storage
-- Daily part files with pre-write size checks (newline included), a total
-- retention budget, verified saves, and an in-memory retry queue. Part
-- contents are cached after first load (FiveM's SaveResourceFile rewrites
-- whole files; the cache avoids re-reading up to 1 MiB per incident).
local storage = { persisted = 0, failed = 0, pending = {}, files = {}, currentPart = {} }
local lastStorageWarnAt = 0

local function partFileName(dateStr, part)
    if part <= 1 then return ('incidents-%s.jsonl'):format(dateStr) end
    return ('incidents-%s.%d.jsonl'):format(dateStr, part)
end

local function maxIncidentParts()
    local maxBytes = math.max(1, Config.MaxIncidentFileBytes or 1048576)
    local retention = Config.IncidentRetentionBytes or 5242880
    local byRetention = math.max(1, math.floor(retention / maxBytes))
    local byConfig = Config.MaxIncidentPartsPerDay or 5
    return math.max(1, math.min(byConfig, math.max(byRetention, 1)))
end

local function loadPart(fname)
    local st = storage.files[fname]
    if st then return st end
    local content = ''
    local ok, loaded = pcall(LoadResourceFile, GetCurrentResourceName(), fname)
    if ok and loaded then content = loaded end
    st = { content = content, size = #content }
    storage.files[fname] = st
    return st
end

local function savePart(fname, st)
    local ok, saved = pcall(SaveResourceFile, GetCurrentResourceName(), fname, st.content)
    return ok and saved ~= false
end

local function discoverPart(dateStr)
    local maxBytes = Config.MaxIncidentFileBytes or 1048576
    local cap = maxIncidentParts()
    local part = 1
    while part <= cap do
        local st = loadPart(partFileName(dateStr, part))
        if st.size < maxBytes then break end
        if part == cap then break end
        part = part + 1
    end
    storage.currentPart[dateStr] = part
    return part
end

local function writeIncidentLine(line)
    local dateStr = os.date('!%Y-%m-%d')
    local maxBytes = Config.MaxIncidentFileBytes or 1048576
    local cap = maxIncidentParts()
    local lineBytes = #line + 1 -- newline included in the budget
    local part = storage.currentPart[dateStr] or discoverPart(dateStr)
    local fname = partFileName(dateStr, part)
    local st = loadPart(fname)
    -- Advance until a part with room (wrapping truncates the oldest part).
    -- A plain next-part step is not enough after wrap-around reuse, when
    -- the following parts still hold the previous cycle's records.
    local guard = 0
    while st.size > 0 and st.size + lineBytes > maxBytes do
        guard = guard + 1
        if guard > cap + 1 then break end
        if part < cap then
            part = part + 1
            storage.currentPart[dateStr] = part
            fname = partFileName(dateStr, part)
            st = loadPart(fname)
        else
            -- Retention full: truncate the oldest part and reuse it so the
            -- newest evidence always survives within the budget.
            local oldestName = partFileName(dateStr, 1)
            local ost = loadPart(oldestName)
            ost.content = ''
            ost.size = 0
            if not savePart(oldestName, ost) then return false end
            counts.storageTruncatedParts = (counts.storageTruncatedParts or 0) + 1
            part = 1
            storage.currentPart[dateStr] = 1
            fname = oldestName
            st = ost
        end
    end
    -- A single record larger than the cap is written alone into an empty
    -- part (explicitly allowed; the NEXT record rotates away).
    local prevContent, prevSize = st.content, st.size
    st.content = prevContent .. line .. '\n'
    st.size = prevSize + lineBytes
    if savePart(fname, st) then
        storage.persisted = storage.persisted + 1
        return true
    end
    st.content, st.size = prevContent, prevSize
    return false
end

local function queuePendingLine(line)
    if #storage.pending < 100 then
        storage.pending[#storage.pending + 1] = line
    else
        storage.failed = storage.failed + 1
    end
end

local function persistLine(line)
    while #storage.pending > 0 do
        if writeIncidentLine(storage.pending[1]) then
            table.remove(storage.pending, 1)
        else
            break
        end
    end
    if #storage.pending == 0 then
        if not writeIncidentLine(line) then
            queuePendingLine(line)
        end
    else
        queuePendingLine(line)
    end
    if #storage.pending > 0 then
        local now = os.time()
        if now - lastStorageWarnAt >= 60 then
            lastStorageWarnAt = now
            print(('[blink-companion] WARNING: incident storage failing — %d pending (see /sessionstatus)'):format(#storage.pending))
        end
    end
end

local function purgeTodayIncidents()
    local dateStr = os.date('!%Y-%m-%d')
    local purged = 0
    for part = 1, maxIncidentParts() do
        local fname = partFileName(dateStr, part)
        local st = storage.files[fname]
        if st and st.size > 0 then
            st.content = ''
            st.size = 0
            if savePart(fname, st) then purged = purged + 1 end
        end
    end
    storage.pending = {}
    storage.currentPart[dateStr] = 1
    return purged
end

local function appendIncident(payload, opts)
    opts = opts or {}
    seq = seq + 1
    payload.schema = 2
    payload.seq = seq
    payload.ts = os.time()
    payload.tsIso = os.date('!%Y-%m-%dT%H:%M:%SZ', payload.ts)
    payload.server = Config.ServerName
    payload.resource = GetCurrentResourceName()

    if payload.source ~= nil and BlinkFramework then
        local fw = BlinkFramework.getInfo(payload.source)
        payload.framework = fw.framework or BlinkFramework.name
        payload.job = fw.job
        payload.frameworkGroup = fw.group
    end

    payload.serverInstanceId = INSTANCE_ID
    payload.eventId = (function()
        local h = 5381
        local s = tostring(seq) .. '|' .. tostring(payload.ts) .. '|' .. tostring(payload.type) .. '|' .. tostring(payload.source)
        for i = 1, #s do h = ((h * 33) + string.byte(s, i)) % 281474976710656 end
        return ('%012x'):format(h)
    end)()
    if payload.source ~= nil then
        local sessForId = sessions[tostring(payload.source)]
        if sessForId and sessForId.sessionId then payload.sessionId = sessForId.sessionId end
    end

    if payload.source ~= nil and Config.LogIpAddresses and not payload.ip then
        payload.ip = getPlayerIp(payload.source)
    end

    if payload.type == 'session_join' and payload.source ~= nil then
        local sess = sessions[tostring(payload.source)]
        if sess and sess.joinedAt then
            payload.fullyConnectedAfterSeconds = math.max(0, payload.ts - sess.joinedAt)
        end
    end

    if payload.source ~= nil and Config.EconomyInLogs then
        local session = sessions[tostring(payload.source)]
        local live = nil
        if BlinkFramework and BlinkFramework.getEconomy then
            local okLive, result = pcall(BlinkFramework.getEconomy, payload.source)
            if okLive then live = result end
        end
        local snap = session and session.economy or nil
        local econ = live or snap
        if econ then
            payload.cash = econ.cash
            payload.bank = econ.bank
            payload.playtimeMinutes = econ.playtimeMinutes
        end
        if snap then
            payload.vehiclesOwned = snap.vehiclesOwned
            payload.propertiesOwned = snap.propertiesOwned
        end
    end

    if opts.downgradeIfTrusted ~= false and isTrusted(payload) and DOWNGRADE[payload.severity] then
        payload.severity = DOWNGRADE[payload.severity]
        payload.trusted = true
    end

    counts.total = counts.total + 1
    counts[payload.type] = (counts[payload.type] or 0) + 1

    ring[#ring + 1] = payload
    if #ring > 100 then table.remove(ring, 1) end

    local fwText = payload.framework and (' framework=' .. cleanText(payload.framework) .. (payload.job and ('/' .. cleanText(payload.job)) or '')) or ''
    print(('[blink-companion][%s] %s%s | player=%s (id %s) ip=%s resource=%s event=%s msg=%s'):format(
        string.upper(payload.severity or 'info'), payload.type, fwText, cleanText(payload.playerName or '?'),
        tostring(payload.source), cleanText(payload.ip or '-'),
        cleanText(payload.invokingResource or payload.resourceName or payload.resource or '-'),
        cleanText(payload.event or '-'), cleanText(truncate(payload.message or '-', 120))))

    local okLine, line = pcall(json.encode, payload)
    if not okLine then
        -- Never let an exotic payload (inf/NaN numbers, cycles via a future
        -- field) kill the handler: fall back to a minimal safe record.
        local okFallback, fallback = pcall(json.encode, {
            schema = 2, seq = seq, ts = payload.ts, tsIso = payload.tsIso,
            type = payload.type, severity = payload.severity,
            message = 'incident payload failed JSON encoding; see console line above',
        })
        line = okFallback and fallback or nil
    end
    if line then
        persistLine(line)
    else
        storage.failed = storage.failed + 1
    end

    sendWebhook(payload)

    if Config.EmitIncidentEvent then
        local evName = Config.IncidentEventName or 'core:securityIncident'
        pcall(function() TriggerEvent(evName, payload) end)
    end
    return payload
end

local function playerNameOf(src)
    local ok, name = pcall(GetPlayerName, src)
    if ok then return name end
    return nil
end

local function takeAction(src)
    local action = Config.HoneypotAction or 'log'
    if action == 'log' then return end
    if action == 'ban' and type(Config.BanPlayer) == 'function' then
        local ok = pcall(Config.BanPlayer, src, Config.ActionReason)
        if ok then return end
        action = 'kick'
    end
    if action == 'kick' then
        pcall(DropPlayer, src, Config.ActionReason)
    end
end

-- ---------------------------------------------------------------- honeypots
-- Deliberately boring names: plausible gameplay/economy events with a
-- hashed suffix. No product branding, no "admin/sysop" giveaways, and no
-- shared suffix pattern for a cheat dumping the resource to recognize.
local HONEYPOT_BASES = {
    'economy:adjustBalance', 'economy:transferFunds',
    'inventory:grantItem', 'inventory:removeItem',
    'jobs:setGrade', 'jobs:setJob',
    'garage:spawnVehicle', 'garage:deleteVehicle',
    'medical:treatPlayer', 'medical:revivePlayer',
    'player:setGroup', 'player:healPlayer',
    'player:teleportTo', 'player:freezePlayer',
    'world:spawnPed', 'world:removeEntity',
    'interaction:giveItem', 'interaction:giveCash',
}

for _, base in ipairs(HONEYPOT_BASES) do
    local eventName = base .. ':' .. eventHash(base)
    RegisterNetEvent(eventName)
    AddEventHandler(eventName, function(...)
        local src = source
        local now = os.time()
        local key = tostring(src) .. '|' .. eventName
        counts.honeypots = (counts.honeypots or 0) + 1
        local throttled = (lastHoneypot[key] and (now - lastHoneypot[key]) < (Config.HoneypotThrottleSeconds or 10)) or false
        lastHoneypot[key] = now

        -- Burst tracking runs even when the single-hit log is throttled.
        local hits = pushWindow(honeypotHits, tostring(src), 1, now, Config.HoneypotBurstWindowSeconds or 60)
        if #hits >= (Config.HoneypotBurstCount or 5) and not (burstLoggedAt[tostring(src)] and (now - burstLoggedAt[tostring(src)]) < 300) then
            burstLoggedAt[tostring(src)] = now
            appendIncident({
                type = 'honeypot_burst',
                severity = 'critical',
                source = src,
                playerName = playerNameOf(src),
                identifiers = collectIdentifiers(src),
                event = eventName,
                hitsInWindow = #hits,
                message = ('%d honeypot hits in %ds — systematic event probing/firing.'):format(#hits, Config.HoneypotBurstWindowSeconds or 60),
            })
        end
        if throttled then return end

        local invoking = nil
        local okInv, res = pcall(GetInvokingResource)
        if okInv then invoking = res end

        appendIncident({
            type = 'honeypot',
            severity = 'high',
            source = src,
            playerName = playerNameOf(src),
            identifiers = collectIdentifiers(src),
            event = eventName,
            invokingResource = invoking,
            argsPreview = Config.LogHoneypotArgs and serializeArgs({ ... }) or nil,
            message = 'Honeypot event fired by client (no legitimate resource fires this).',
        })
        takeAction(src)
    end)
end

-- ------------------------------------------------------------ money anomalies
-- QBCore/Qbox fire these server-internally with the player id as first arg.
-- Registered unconditionally: never firing is harmless without the framework.
local function onMoneyChange(srcArg, moneyType, amount, reason)
    -- Spoof guard: QBCore/Qbox fire this server-internally with the player id
    -- as first arg, but a client can also trigger the net event directly and
    -- name a VICTIM. When the event originates from a client, FiveM sets the
    -- global `source` to that client — only trust the call if it names
    -- itself. Server-internal calls have no client source and fall back to
    -- the explicit arg.
    local globalSrc = tonumber(source)
    local argSrc = tonumber(srcArg)
    if globalSrc and globalSrc > 0 and argSrc ~= globalSrc then return end
    local src = (globalSrc and globalSrc > 0) and globalSrc or argSrc
    if not src or not playerNameOf(src) then return end
    local value = tonumber(amount) or 0
    -- Reject NaN (comparisons are all false, would poison window sums and
    -- JSON) and infinities a client can smuggle in a msgpack double.
    if value ~= value or value == math.huge or value == -math.huge then return end
    if value <= 0 then return end
    local now = os.time()
    local srcKey = tostring(src)
    local window = pushWindow(moneyWindows, srcKey, value, now, Config.MoneyWindowSeconds or 60)

    local function maybeLog(kind, severity, message, extra)
        local mkey = srcKey .. '|' .. kind
        if moneyLoggedAt[mkey] and (now - moneyLoggedAt[mkey]) < 60 then return end
        moneyLoggedAt[mkey] = now
        local invoking = nil
        if globalSrc and globalSrc > 0 then
            local okInv, res = pcall(GetInvokingResource)
            if okInv then invoking = res end
        end
        local payload = {
            type = 'money_anomaly',
            severity = severity,
            source = src,
            playerName = playerNameOf(src),
            invokingResource = invoking,
            identifiers = collectIdentifiers(src),
            moneyType = tostring(moneyType),
            amount = value,
            reason = reason and truncate(tostring(reason), 120) or nil,
            windowSum = windowSum(window),
            message = message,
        }
        for k, v in pairs(extra or {}) do payload[k] = v end
        appendIncident(payload)
    end

    local large = Config.LargeMoneyDelta or 0
    local windowThreshold = Config.MoneyWindowThreshold or 0
    if large > 0 and value >= large then
        maybeLog('single', 'medium', ('Single positive money delta +%s (%s).'):format(tostring(value), tostring(moneyType)))
    elseif windowThreshold > 0 and windowSum(window) >= windowThreshold then
        maybeLog('window', 'medium', ('Positive money window sum +%s in %ds (%s).'):format(
            tostring(windowSum(window)), Config.MoneyWindowSeconds or 60, tostring(moneyType)))
    end
end

RegisterNetEvent('QBCore:Server:OnMoneyChange')
AddEventHandler('QBCore:Server:OnMoneyChange', onMoneyChange)
RegisterNetEvent('qbx_core:server:onMoneyChange')
AddEventHandler('qbx_core:server:onMoneyChange', onMoneyChange)

-- ------------------------------------------------------------ vehicle bursts
AddEventHandler('entityCreating', function(entity)
    local src = tonumber(source)
    if not src or src <= 0 then return end
    local ok, etype = pcall(GetEntityType, entity)
    if not ok or etype ~= 2 then return end -- vehicles only
    local now = os.time()
    local srcKey = tostring(src)
    local q = pushWindow(vehicleWindows, srcKey, 1, now, Config.VehicleBurstWindowSeconds or 60)
    local threshold = Config.VehicleBurstThreshold or 10
    if #q < threshold then return end
    if vehicleLoggedAt[srcKey] and (now - vehicleLoggedAt[srcKey]) < 120 then return end
    vehicleLoggedAt[srcKey] = now
    appendIncident({
        type = 'vehicle_burst',
        severity = 'medium',
        source = src,
        playerName = playerNameOf(src),
        identifiers = collectIdentifiers(src),
        creationsInWindow = #q,
        message = ('%d player-created vehicles in %ds — spawn-menu shape (ambient/server vehicles ignored).'):format(
            #q, Config.VehicleBurstWindowSeconds or 60),
    })
end)

-- ------------------------------------------------------------ resource watch
local function isWatchedExact(resourceName)
    for _, name in ipairs(Config.WatchedResources or {}) do
        if name == resourceName then return true end
    end
    return false
end

local function matchesWatchPattern(resourceName)
    local low = string.lower(resourceName)
    for _, pat in ipairs(Config.WatchNamePatterns or {}) do
        if string.find(low, string.lower(pat), 1, true) then return true end
    end
    return false
end

-- ------------------------------------------------------- self restart-gap
-- A tiny state file lets the NEXT start tell "clean restart" apart from
-- "this resource was stopped/crashed without stopping cleanly" (e.g. by an
-- exploit in another resource). Best-effort: a hard crash looks identical,
-- hence the wording below.
local STATE_FILE = 'state.json'

local function readState()
    local raw = nil
    local okRaw, loaded = pcall(LoadResourceFile, GetCurrentResourceName(), STATE_FILE)
    if okRaw then raw = loaded end
    if not raw then return nil end
    local ok, decoded = pcall(json.decode, raw)
    if ok and type(decoded) == 'table' then return decoded end
    return nil
end

local function writeState(state)
    pcall(function()
        SaveResourceFile(GetCurrentResourceName(), STATE_FILE, json.encode(state))
    end)
end

-- ------------------------------------------------------------ update check
-- On start (delayed a few seconds so startup logs stay readable) ask GitHub
-- for the latest BLINK-Companion release. ETag-cached in state.json so
-- restarts cost one cheap conditional request. A newer release prints a
-- loud banner in the server console (visible in txAdmin). Fail-soft: any
-- network/parse problem is silent unless Config.Debug.
local updateCache = { etag = nil, latest = nil, checkedAt = nil }
local updateCheckRunning = false
local updateAnnounced = false

local function currentVersion()
    local ok, v = pcall(GetResourceMetadata, GetCurrentResourceName(), 'version')
    if ok and v then return tostring(v) end
    return Config.Version or '0.0.0'
end

local function parseVersion(v)
    local parts = {}
    for seg in tostring(v or ''):gsub('^v', ''):gmatch('[^%.]+') do
        parts[#parts + 1] = tonumber(seg) or 0
    end
    return parts
end

local function isNewerVersion(latest, current)
    local a, b = parseVersion(latest), parseVersion(current)
    for i = 1, math.max(#a, #b) do
        local av, bv = a[i] or 0, b[i] or 0
        if av ~= bv then return av > bv end
    end
    return false
end

local function findHeader(headers, name)
    if type(headers) ~= 'table' then return nil end
    local wanted = string.lower(name)
    for k, v in pairs(headers) do
        if string.lower(tostring(k)) == wanted then return v end
    end
    return nil
end

local function persistUpdateCache()
    writeState({
        startedAt = watchedStartedAt[GetCurrentResourceName()] or RESOURCE_STARTED_AT,
        cleanShutdown = false,
        version = currentVersion(),
        updateEtag = updateCache.etag,
        updateLatest = updateCache.latest,
        updateCheckedAt = updateCache.checkedAt,
    })
end

local function checkForUpdates()
    if updateCheckRunning then return end
    updateCheckRunning = true
    local headers = {
        ['User-Agent'] = 'BlinkCompanion/' .. currentVersion(),
        ['Accept'] = 'application/vnd.github+json',
    }
    if updateCache.etag then headers['If-None-Match'] = updateCache.etag end
    local okCall = pcall(function()
        PerformHttpRequest('https://api.github.com/repos/account-IlIl/BLINK-Companion/releases/latest',
            function(status, body, respHeaders)
                updateCheckRunning = false
                local latest = updateCache.latest
                if status == 200 and body then
                    local okDec, data = pcall(json.decode, body)
                    if okDec and type(data) == 'table' and data.tag_name then
                        latest = tostring(data.tag_name):gsub('^v', '')
                        updateCache.etag = findHeader(respHeaders, 'etag') or updateCache.etag
                    end
                elseif status ~= 304 and Config.Debug then
                    print(('[blink-companion] update check failed (HTTP %s)'):format(tostring(status)))
                end
                if latest then updateCache.latest = latest end
                updateCache.checkedAt = os.time()
                persistUpdateCache()
                if latest and isNewerVersion(latest, currentVersion()) and not updateAnnounced then
                    updateAnnounced = true
                    print('[blink-companion] ============================================================')
                    print(('[blink-companion] UPDATE AVAILABLE: v%s (you have v%s)'):format(latest, currentVersion()))
                    print('[blink-companion] Download the new zip: https://github.com/account-IlIl/BLINK-Companion/releases')
                    print('[blink-companion] ============================================================')
                end
            end, 'GET', '', headers)
    end)
    if not okCall then updateCheckRunning = false end
end

-- ------------------------------------------------------- discord bot bridge
-- Webhooks are one-way (server -> Discord). For staff to RUN commands from
-- Discord (out of game), the resource polls ONE configured channel via the
-- Discord REST API with a bot token and executes prefix commands from
-- allowlisted users/roles only. No gateway/websocket, no client surface.
local botLastMessageId = nil
local botPollTimer = nil
local botPollRunning = false
local botCursorInitialized = false
local bot429Streak = 0
local botSeenIds = {}
local botSeenCount = 0

local function markBotMessageSeen(id)
    local key = tostring(id)
    if botSeenIds[key] then return true end
    botSeenIds[key] = true
    botSeenCount = botSeenCount + 1
    if botSeenCount > 1000 then
        botSeenIds = {}
        botSeenCount = 0
        botSeenIds[key] = true
        botSeenCount = 1
    end
    return false
end

local function persistBotCursor()
    local prev = readState() or {}
    prev.botLastMessageId = botLastMessageId
    prev.startedAt = prev.startedAt or RESOURCE_STARTED_AT
    prev.cleanShutdown = false
    prev.version = currentVersion()
    prev.updateEtag = updateCache.etag
    prev.updateLatest = updateCache.latest
    prev.updateCheckedAt = updateCache.checkedAt
    writeState(prev)
end

local function discordBotConfigured()
    return Config.DiscordBotToken and Config.DiscordBotToken ~= ''
        and Config.DiscordCommandChannelId and Config.DiscordCommandChannelId ~= ''
end

local function discordAuthorized(msg)
    local author = msg and msg.author or nil
    if not author or author.bot then return false end
    for _, id in ipairs(Config.DiscordAllowedUserIds or {}) do
        if tostring(author.id) == tostring(id) then return true end
    end
    local roles = msg.member and msg.member.roles or nil
    if type(roles) == 'table' then
        for _, r in ipairs(roles) do
            for _, allowed in ipairs(Config.DiscordAllowedRoleIds or {}) do
                if tostring(r) == tostring(allowed) then return true end
            end
        end
    end
    return false
end

local function isNewerMessageId(id, last)
    if not last then return true end
    id, last = tostring(id), tostring(last)
    if #id ~= #last then return #id > #last end
    return id > last
end

local function discordReply(embed)
    local channelId = tostring(Config.DiscordCommandChannelId)
    pcall(function()
        PerformHttpRequest('https://discord.com/api/v10/channels/' .. channelId .. '/messages',
            function(status)
                if status and status >= 400 then
                    counts.botDeliveryFailures = (counts.botDeliveryFailures or 0) + 1
                    if Config.Debug then
                        print(('[blink-companion] discord bot reply failed (HTTP %s)'):format(tostring(status)))
                    end
                end
            end, 'POST',
            json.encode({ embeds = { embed } }),
            {
                ['Authorization'] = 'Bot ' .. Config.DiscordBotToken,
                ['Content-Type'] = 'application/json',
            })
    end)
end

local function botFooter(payloadType)
    return ('Blink Companion by ox0n · %s · %s'):format(
        cleanText(Config.ServerName or 'FiveM server'), os.date('!%Y-%m-%dT%H:%M:%SZ'))
end

local function botStatusEmbed()
    local active = 0
    for _ in pairs(sessions) do active = active + 1 end
    local fields = {}
    addField(fields, 'Framework', BlinkFramework and BlinkFramework.name or 'standalone', true)
    addField(fields, 'Uptime', formatDuration(os.time() - RESOURCE_STARTED_AT), true)
    addField(fields, 'Incidents', tostring(counts.total) .. ' (honeypots: ' .. tostring(counts.honeypots or 0) .. ')', true)
    addField(fields, 'Active sessions', tostring(active), true)
    addField(fields, 'Watched resources', tostring(#(Config.WatchedResources or {})), true)
    addField(fields, 'Privacy',
        ('IP local=%s discord=%s · args local=%s webhook=%s'):format(
            Config.LogIpAddresses and 'on' or 'off', Config.DiscordSendIp and 'on' or 'off',
            Config.LogHoneypotArgs and 'on' or 'off', Config.WebhookSendArgs and 'on' or 'off'), false)
    addField(fields, 'Incident storage',
        ('persisted=%d pending=%d failed=%d'):format(storage.persisted, #storage.pending, storage.failed), false)
    addField(fields, 'Bot delivery failures', tostring(counts.botDeliveryFailures or 0), true)
    if Config.UpdateCheck then
        local upd = 'not checked yet'
        if updateCache.latest then
            if isNewerVersion(updateCache.latest, currentVersion()) then
                upd = ('v%s AVAILABLE'):format(updateCache.latest)
            else
                upd = ('up to date (v%s)'):format(updateCache.latest)
            end
        end
        addField(fields, 'Update', upd, true)
    end
    return {
        title = '🛰️ Companion status',
        color = WEBHOOK_COLORS.info,
        fields = fields,
        footer = { text = botFooter('status') },
        timestamp = os.date('!%Y-%m-%dT%H:%M:%SZ'),
    }
end

local function botRecentEmbed(args)
    local n, typeFilter = 5, nil
    for _, a in ipairs(args) do
        local num = tonumber(a)
        if num then n = math.floor(num) elseif not typeFilter then typeFilter = string.lower(a) end
    end
    if n < 1 then n = 1 elseif n > 20 then n = 20 end
    local lines, picked = {}, 0
    for i = #ring, 1, -1 do
        local p = ring[i]
        if not typeFilter or string.lower(p.type or '') == typeFilter then
            picked = picked + 1
            lines[#lines + 1] = ('#%d %s **%s** %s (id %s) — %s'):format(
                p.seq or i, SEVERITY_EMOJI[p.severity] or '', p.type or '?',
                cleanText(p.playerName or p.resourceName or '?'), tostring(p.source),
                truncate(cleanText(p.message or ''), 110))
            if picked >= n then break end
        end
    end
    return {
        title = '🕘 Recent incidents',
        description = #lines > 0 and truncate(table.concat(lines, '\n'), 3500) or 'No incidents recorded yet.',
        color = WEBHOOK_COLORS.info,
        footer = { text = botFooter('recent') },
        timestamp = os.date('!%Y-%m-%dT%H:%M:%SZ'),
    }
end

local function botPlayerEmbed(query)
    local function notFoundEmbed()
        return {
            title = '🔍 Player not found',
            description = ('No connected player matches `%s`. Try `!players` for the current list.'):format(cleanText(query)),
            color = WEBHOOK_COLORS.medium,
            footer = { text = botFooter('player') },
            timestamp = os.date('!%Y-%m-%dT%H:%M:%SZ'),
        }
    end
    local foundSrc, foundSession = nil, nil
    local numericId = tonumber(query)
    if numericId then
        -- Exact server ID wins outright.
        foundSession = sessions[tostring(numericId)]
        if foundSession then foundSrc = numericId end
    else
        local qlower = string.lower(query)
        local exacts, partials = {}, {}
        for srcKey, sess in pairs(sessions) do
            local name = sess.name or playerNameOf(tonumber(srcKey))
            if name then
                if string.lower(name) == qlower then
                    exacts[#exacts + 1] = { src = tonumber(srcKey), sess = sess, name = name }
                elseif string.find(string.lower(name), qlower, 1, true) then
                    partials[#partials + 1] = { src = tonumber(srcKey), sess = sess, name = name }
                end
            end
        end
        local function ambiguousEmbed(candidates)
            table.sort(candidates, function(a, b) return (a.name or '') < (b.name or '') end)
            local lines = {}
            for _, c in ipairs(candidates) do
                lines[#lines + 1] = ('`%s` — ID %s'):format(cleanText(c.name or '?'), tostring(c.src))
            end
            return {
                title = '🔍 Multiple players match',
                description = truncate(table.concat(lines, '\n'), 1500) ..
                    '\n\nUse the exact ID or full name to narrow it down.',
                color = WEBHOOK_COLORS.medium,
                footer = { text = botFooter('player') },
                timestamp = os.date('!%Y-%m-%dT%H:%M:%SZ'),
            }
        end
        if #exacts == 1 then
            foundSrc, foundSession = exacts[1].src, exacts[1].sess
        elseif #exacts > 1 then
            return ambiguousEmbed(exacts)
        elseif #partials == 1 then
            foundSrc, foundSession = partials[1].src, partials[1].sess
        elseif #partials > 1 then
            return ambiguousEmbed(partials)
        end
    end
    if not foundSrc then
        return notFoundEmbed()
    end
    -- Revalidate: the session must still be the one we resolved.
    if sessions[tostring(foundSrc)] ~= foundSession then
        return notFoundEmbed()
    end
    local identifiers = collectIdentifiers(foundSrc)
    local econ = nil
    if BlinkFramework and BlinkFramework.getEconomy then
        local okE, result = pcall(BlinkFramework.getEconomy, foundSrc)
        if okE then econ = result end
    end
    local snap = foundSession.economy
    local fwInfo = nil
    if BlinkFramework and BlinkFramework.getInfo then
        local okInfo, result = pcall(BlinkFramework.getInfo, foundSrc)
        if okInfo then fwInfo = result end
    end
    local fields = {}
    addField(fields, 'Player', cleanText(foundSession.name or playerNameOf(foundSrc) or '?') .. '\nID: ' .. tostring(foundSrc), true)
    local fw = (fwInfo and fwInfo.framework) or (econ and econ.framework) or (BlinkFramework and BlinkFramework.name) or nil
    if fw and fw ~= 'standalone' then
        local fwText = fw
        local job = fwInfo and fwInfo.job or nil
        if job then fwText = fwText .. ' · job: ' .. cleanText(job) end
        addField(fields, 'Framework', fwText, true)
    end
    if Config.LogIpAddresses and Config.DiscordSendIp then
        addField(fields, 'IP address', getPlayerIp(foundSrc), true)
    end
    addField(fields, 'Session duration', formatDuration(os.time() - foundSession.joinedAt), true)
    addField(fields, 'Identifiers', formatIdentifiers(identifiers), false)
    if econ then
        if econ.cash ~= nil then addField(fields, 'Cash', formatMoney(econ.cash), true) end
        if econ.bank ~= nil then addField(fields, 'Bank', formatMoney(econ.bank), true) end
        if econ.playtimeMinutes ~= nil then addField(fields, 'Playtime', formatDuration(econ.playtimeMinutes * 60), true) end
    end
    if snap then
        if snap.vehiclesOwned ~= nil then addField(fields, 'Vehicles owned', tostring(snap.vehiclesOwned), true) end
        if snap.propertiesOwned ~= nil then addField(fields, 'Properties owned', tostring(snap.propertiesOwned), true) end
    end
    return {
        title = '👤 Player lookup',
        color = WEBHOOK_COLORS.info,
        fields = fields,
        footer = { text = botFooter('player') },
        timestamp = os.date('!%Y-%m-%dT%H:%M:%SZ'),
    }
end

local function botPlayersEmbed()
    local lines = {}
    for srcKey, sess in pairs(sessions) do
        local src = tonumber(srcKey)
        local job = nil
        if BlinkFramework and BlinkFramework.getInfo then
            local okE, finfo = pcall(BlinkFramework.getInfo, src)
            if okE and finfo then job = finfo.job end
        end
        lines[#lines + 1] = ('**%s** (id %s)%s · online %s'):format(
            cleanText(sess.name or (src and playerNameOf(src)) or '?'), srcKey,
            job and (' · ' .. cleanText(job)) or '', formatDuration(os.time() - sess.joinedAt))
        if #lines >= 25 then break end
    end
    table.sort(lines)
    return {
        title = '👥 Players online',
        description = #lines > 0 and truncate(table.concat(lines, '\n'), 3500) or 'Nobody connected.',
        color = WEBHOOK_COLORS.info,
        footer = { text = botFooter('players') },
        timestamp = os.date('!%Y-%m-%dT%H:%M:%SZ'),
    }
end

local function botHelpEmbed()
    return {
        title = '🤖 Blink Companion commands',
        description = table.concat({
            '`!status` — framework, uptime, incident counts, update state',
            '`!recent [n] [type]` — last incidents (default 5, max 20; optional type filter)',
            '`!player <id|name>` — connected player detail (economy, identifiers, session time)',
            '`!players` — who is online right now',
            '`!help` — this list',
            '',
            'Staff-only: commands execute only from allowlisted users/roles in this channel.',
        }, '\n'),
        color = WEBHOOK_COLORS.info,
        footer = { text = botFooter('help') },
        timestamp = os.date('!%Y-%m-%dT%H:%M:%SZ'),
    }
end

local function handleBotCommand(content)
    local prefix = Config.DiscordCommandPrefix or '!'
    if not content or content:sub(1, #prefix) ~= prefix then return end
    local tokens = {}
    for tok in content:sub(#prefix + 1):gmatch('%S+') do tokens[#tokens + 1] = tok end
    local cmd = string.lower(tokens[1] or '')
    local args = {}
    for i = 2, #tokens do args[#args + 1] = tokens[i] end
    if cmd == 'status' then
        discordReply(botStatusEmbed())
    elseif cmd == 'recent' then
        discordReply(botRecentEmbed(args))
    elseif cmd == 'player' then
        if args[1] then discordReply(botPlayerEmbed(table.concat(args, ' '))) end
    elseif cmd == 'players' then
        discordReply(botPlayersEmbed())
    elseif cmd == 'help' then
        discordReply(botHelpEmbed())
    end
end

local botPollGen = 0
local pollDiscordCommands
pollDiscordCommands = function()
    if botPollRunning then return end
    if not discordBotConfigured() then return end
    botPollRunning = true
    botPollGen = botPollGen + 1
    local gen = botPollGen
    local function scheduleNext(waitOverride)
        if gen ~= botPollGen then return end
        botPollGen = botPollGen + 1 -- invalidate the watchdog / late callback
        botPollRunning = false
        local waitSec = waitOverride or math.max(5, tonumber(Config.DiscordBotPollSeconds) or 10)
        botPollTimer = SetTimeout(waitSec * 1000, pollDiscordCommands)
    end
    -- Watchdog: if the HTTP callback never fires (hung request), resume
    -- polling instead of stalling forever. A late callback for this
    -- generation is dropped by the gen check in scheduleNext's caller.
    local watchdogMs = (math.max(5, tonumber(Config.DiscordBotPollSeconds) or 10) * 2 + 15) * 1000
    SetTimeout(watchdogMs, function()
        if gen == botPollGen and botPollRunning then scheduleNext() end
    end)
    local path = '/channels/' .. tostring(Config.DiscordCommandChannelId) .. '/messages?limit=100'
    if botLastMessageId then path = path .. '&after=' .. tostring(botLastMessageId) end
    local okCall = pcall(function()
        PerformHttpRequest('https://discord.com/api/v10' .. path,
            function(status, body, respHeaders)
                if gen ~= botPollGen then return end -- watchdog already rescheduled; drop stale response
                if status == 429 then
                    bot429Streak = bot429Streak + 1
                    local retryAfter = tonumber(findHeader(respHeaders, 'retry-after')) or 0
                    local baseWait = math.max(5, tonumber(Config.DiscordBotPollSeconds) or 10)
                    local waitSec = retryAfter > 0 and retryAfter
                        or math.min(300, baseWait * (2 ^ math.min(bot429Streak - 1, 5)))
                    scheduleNext(waitSec)
                    return
                end
                if status == 200 then bot429Streak = 0 end
                if status == 200 and body then
                    local okDec, msgs = pcall(json.decode, body)
                    if okDec and type(msgs) == 'table' then
                        if #msgs > 0 and msgs[1] and msgs[1].id then
                            botLastMessageId = msgs[1].id -- newest first
                        end
                        if not botCursorInitialized then
                            -- First sync: establish the cursor WITHOUT
                            -- replaying historical commands after a restart.
                            botCursorInitialized = true
                            persistBotCursor()
                        else
                            for i = #msgs, 1, -1 do
                                local msg = msgs[i]
                                if type(msg) == 'table' and msg.id and not markBotMessageSeen(msg.id)
                                    and discordAuthorized(msg) then
                                    handleBotCommand(msg.content)
                                end
                            end
                            persistBotCursor()
                        end
                    end
                elseif Config.Debug then
                    print(('[blink-companion] discord bot poll HTTP %s'):format(tostring(status)))
                end
                scheduleNext()
            end, 'GET', '', {
                ['Authorization'] = 'Bot ' .. Config.DiscordBotToken,
                ['User-Agent'] = 'BlinkCompanion/' .. currentVersion(),
            })
    end)
    if not okCall then scheduleNext() end
end

AddEventHandler('onResourceStop', function(resourceName)
    local now = os.time()
    if resourceName == GetCurrentResourceName() then
        local prev = readState()
        writeState({
            startedAt = prev and prev.startedAt or now,
            stoppedAt = now,
            cleanShutdown = true,
            version = currentVersion(),
            updateEtag = updateCache.etag,
            updateLatest = updateCache.latest,
            updateCheckedAt = updateCache.checkedAt,
        })
        return
    end
    stoppedResources[resourceName] = true
    if isWatchedExact(resourceName) then
        local startedAt = watchedStartedAt[resourceName]
        local rapid = startedAt and (now - startedAt) < 120
        appendIncident({
            type = 'resource_stop',
            severity = 'high',
            resourceName = resourceName,
            uptimeSeconds = startedAt and (now - startedAt) or nil,
            message = 'Watched resource stopped' .. (rapid and ' shortly after starting' or '') ..
                '. If this was not a planned restart, investigate immediately (cheaters stop anti-cheat resources).',
        })
        local stops = pushWindow(watchedStopTimes, resourceName, 1, now, 600)
        if #stops >= 3 then
            appendIncident({
                type = 'resource_stop_loop',
                severity = 'high',
                resourceName = resourceName,
                stopsInWindow = #stops,
                message = ('Watched resource stopped %d times in 10 minutes — stop/restart loop.'):format(#stops),
            })
        end
    elseif matchesWatchPattern(resourceName) then
        appendIncident({
            type = 'resource_stop',
            severity = 'info',
            resourceName = resourceName,
            patternMatch = true,
            message = 'Resource matching a watch pattern stopped (not in WatchedResources — consider adding it).',
        })
    end
end)

AddEventHandler('onResourceStart', function(resourceName)
    local now = os.time()
    if resourceName == GetCurrentResourceName() then
        watchedStartedAt[resourceName] = now
        local prevState = readState()
        if prevState then
            updateCache.etag = prevState.updateEtag
            updateCache.latest = prevState.updateLatest
            updateCache.checkedAt = tonumber(prevState.updateCheckedAt) or nil
            botLastMessageId = prevState.botLastMessageId
            botCursorInitialized = botLastMessageId ~= nil
        end
        writeState({ startedAt = now, cleanShutdown = false, version = currentVersion(),
                     updateEtag = updateCache.etag, updateLatest = updateCache.latest,
                     updateCheckedAt = updateCache.checkedAt })
        print(('[blink-companion] started v%s (framework=%s, action=%s, watched=%d). Incidents -> %s + console.'):format(
            currentVersion(), BlinkFramework and BlinkFramework.name or 'standalone',
            Config.HoneypotAction or 'log', #(Config.WatchedResources or {}), incidentFileName()))
        if suffixAutoRandomized then
            print('[blink-companion] No blink_event_suffix convar set: suffix auto-randomized for this run.')
        end
        local prevStartedAt = prevState and tonumber(prevState.startedAt) or nil
        if Config.UpdateCheck then
            SetTimeout(5000, checkForUpdates)
        end
        if discordBotConfigured() then
            botPollTimer = SetTimeout(8000, pollDiscordCommands)
        end
        if prevState and not prevState.cleanShutdown and prevStartedAt and (now - prevStartedAt) > 120 then
            appendIncident({
                type = 'companion_restart_gap',
                severity = 'info',
                previousStartedAt = prevStartedAt,
                gapSeconds = now - prevStartedAt,
                message = 'Previous run left no clean-stop record. An external stop or crash does this — but so do plain server/resource restarts and version updates, so treat as a heads-up, not an alert.',
            }, { downgradeIfTrusted = false })
        end
        return
    end
    if isWatchedExact(resourceName) then
        watchedStartedAt[resourceName] = now
        local wasStopped = stoppedResources[resourceName]
        stoppedResources[resourceName] = nil
        appendIncident({
            type = 'resource_start',
            severity = 'info',
            resourceName = resourceName,
            afterStop = wasStopped or nil,
            message = 'Watched resource started' .. (wasStopped and ' (after a stop — restart?)' or '') .. '.',
        })
    elseif matchesWatchPattern(resourceName) and stoppedResources[resourceName] then
        stoppedResources[resourceName] = nil
        appendIncident({
            type = 'resource_start',
            severity = 'info',
            resourceName = resourceName,
            patternMatch = true,
            afterStop = true,
            message = 'Pattern-matched resource restarted after a stop.',
        })
    end
end)

-- ------------------------------------------------------------------- sessions
-- Tracking starts at playerJoining (real player id). playerConnecting only
-- has a temporary id and no framework player object yet, which used to make
-- join embeds carry a bogus id and no economy data. Join-related incidents
-- are QUEUED and flushed by the economy polls below once the player object
-- exists, so embeds include the economy snapshot; standalone flushes
-- immediately, framework servers flush at the first ready poll (5s-10m).
local pendingJoins = {}
local joinQueue = nil

local function queueJoinIncident(payload, opts)
    if joinQueue then
        joinQueue[#joinQueue + 1] = { payload = payload, opts = opts }
    else
        appendIncident(payload, opts)
    end
end

local function flushPendingJoin(srcKey)
    local pending = pendingJoins[srcKey]
    if not pending then return end
    pendingJoins[srcKey] = nil
    local srcNum = tonumber(srcKey)
    if Config.EconomyInLogs and srcNum then pcall(refreshEconomySnapshot, srcNum) end
    for _, item in ipairs(pending) do
        appendIncident(item.payload, item.opts)
    end
end

-- NOTE: no framework player-loaded event handlers here. Listening on
-- QBCore/Qbox/ESX loaded events makes FiveM log "event ... was not safe
-- for net" (and registering them for net would let clients spoof a flush).
-- The polls below detect the player object directly, core-agnostically.
-- Queued join incidents flush at the first poll where the player object
-- actually exists (citizenid/cash present), and at the latest after
-- 10 minutes. Polls also keep the vehicles/properties snapshot fresh for
-- later incidents while the player stays connected.
local ECONOMY_POLL_OFFSETS = { 5, 15, 30, 60, 120, 300, 600 }
local scheduleEconomyPoll
scheduleEconomyPoll = function(srcKey, idx)
    local session = sessions[srcKey]
    if not session then return end
    local offset = ECONOMY_POLL_OFFSETS[idx]
    if not offset then return end
    local prev = ECONOMY_POLL_OFFSETS[idx - 1] or 0
    session.pollTimer = SetTimeout((offset - prev) * 1000, function()
        local sess = sessions[srcKey]
        if not sess then return end
        sess.pollTimer = nil
        if Config.EconomyInLogs then pcall(refreshEconomySnapshot, tonumber(srcKey)) end
        local econ = sess.economy
        local ready = econ and (econ.citizenid ~= nil or econ.cash ~= nil)
        local isLast = idx >= #ECONOMY_POLL_OFFSETS
        if pendingJoins[srcKey] and (ready or isLast) then
            flushPendingJoin(srcKey)
        end
        if sessions[srcKey] then scheduleEconomyPoll(srcKey, idx + 1) end
    end)
end

local function handlePlayerJoining(playerName)
    local src = source
    local srcKey = tostring(src)
    local now = os.time()
    local identifiers = collectIdentifiers(src)
    local license = collectIdentifiers(src, { 'license' }).license
    sessions[srcKey] = { joinedAt = now, name = playerName, license = license, sessionId = randHex(16) }
    joinQueue = {}

    if license then
        -- Bound the forever-growing per-license history maps: on a public
        -- server every unique license would otherwise accumulate forever.
        -- Past 10k known licenses, forget rename/reconnect history (live
        -- duplicate-session tracking in licenseToSource is unaffected).
        if not lastNameByLicense[license] then
            licenseMetaCount = licenseMetaCount + 1
            if licenseMetaCount > 10000 then
                lastNameByLicense = {}
                joinTimes = {}
                reconnectLoggedAt = {}
                licenseMetaCount = 1
            end
        end
        -- Alt-account linkage: same IP (or same Discord id) previously tied
        -- to a DIFFERENT license. Household/shared IPs exist, hence medium
        -- + staff corroboration, never an auto-action. Pairings are recorded
        -- AFTER the checks so a first-ever join never flags itself. The
        -- other licenses are only written into the incident when 'license'
        -- is in Config.LogIdentifierTypes (internal tracking is unaffected).
        local ip = getPlayerIp(src)
        local discordVal = collectIdentifiers(src, { 'discord' }).discord
        if ip and not ipLicenses[ip] then
            ipMetaCount = ipMetaCount + 1
            if ipMetaCount > 5000 then
                ipLicenses = {}
                discordLicenses = {}
                ipMetaCount = 1
            end
        end
        if Config.AltDetection ~= false then
            local function otherLicenses(map, key)
                local out, names = {}, {}
                local rec = key and map[key] or nil
                if rec then
                    for lic in pairs(rec) do
                        if lic ~= license then
                            out[#out + 1] = lic
                            if lastNameByLicense[lic] then names[#names + 1] = lastNameByLicense[lic] end
                        end
                    end
                end
                return out, names
            end
            if ip then
                local others, names = otherLicenses(ipLicenses, ip)
                if #others > 0 then
                    queueJoinIncident({
                        type = 'alt_ip_shared',
                        severity = 'medium',
                        source = src,
                        playerName = playerName,
                        identifiers = identifiers,
                        ip = Config.LogIpAddresses and ip or nil,
                        otherLicenses = logsLicenseId() and others or nil,
                        otherNames = #names > 0 and names or nil,
                        message = 'Connection IP was previously used by a different license (possible alt account — shared/household IPs exist, corroborate).',
                    })
                end
            end
            if discordVal then
                local others, names = otherLicenses(discordLicenses, discordVal)
                if #others > 0 then
                    queueJoinIncident({
                        type = 'alt_discord_shared',
                        severity = 'medium',
                        source = src,
                        playerName = playerName,
                        identifiers = identifiers,
                        otherLicenses = logsLicenseId() and others or nil,
                        otherNames = #names > 0 and names or nil,
                        message = 'Discord identifier was previously used by a different license (possible alt account — corroborate).',
                    })
                end
            end
        end
        if ip then
            if not ipLicenses[ip] then ipLicenses[ip] = {} end
            ipLicenses[ip][license] = { lastSeen = now, name = playerName }
        end
        if discordVal then
            if not discordLicenses[discordVal] then discordLicenses[discordVal] = {} end
            discordLicenses[discordVal][license] = true
        end

        -- Duplicate live session on the same primary identifier.
        if Config.DuplicateSessionCheck and licenseToSource[license] and licenseToSource[license] ~= srcKey then
            queueJoinIncident({
                type = 'duplicate_session',
                severity = 'medium',
                source = src,
                playerName = playerName,
                identifiers = identifiers,
                otherSource = tonumber(licenseToSource[license]),
                message = 'Same license identifier connected from two player ids at once.',
            })
        end
        licenseToSource[license] = srcKey

        -- Rename tracking (same license, new name).
        local prevName = lastNameByLicense[license]
        if prevName and prevName ~= playerName then
            queueJoinIncident({
                type = 'session_rename',
                severity = 'info',
                source = src,
                playerName = playerName,
                identifiers = identifiers,
                previousName = prevName,
                message = 'Player name changed for this license since a previous session.',
            })
        end
        lastNameByLicense[license] = playerName

        -- Reconnect loop.
        local joins = pushWindow(joinTimes, license, 1, now, Config.ReconnectLoopWindowSeconds or 300)
        if #joins >= (Config.ReconnectLoopCount or 5)
            and not (reconnectLoggedAt[license] and (now - reconnectLoggedAt[license]) < 300) then
            reconnectLoggedAt[license] = now
            queueJoinIncident({
                type = 'reconnect_loop',
                severity = 'medium',
                source = src,
                playerName = playerName,
                identifiers = identifiers,
                joinsInWindow = #joins,
                message = ('%d joins for one license in %ds — reconnect loop shape.'):format(
                    #joins, Config.ReconnectLoopWindowSeconds or 300),
            })
        end
    end

    if Config.LogSessions then
        queueJoinIncident({
            type = 'session_join',
            severity = 'info',
            source = src,
            playerName = playerName,
            identifiers = identifiers,
            message = 'Player fully connected.',
        }, { downgradeIfTrusted = false })
    end

    local queued = joinQueue
    joinQueue = nil
    local fwName = BlinkFramework and BlinkFramework.name or 'standalone'
    if fwName == 'standalone' then
        for _, item in ipairs(queued) do appendIncident(item.payload, item.opts) end
    elseif #queued > 0 then
        pendingJoins[srcKey] = queued
        scheduleEconomyPoll(srcKey, 1)
    end
end

AddEventHandler('playerJoining', function()
    handlePlayerJoining(playerNameOf(source))
end)

-- Per-source state cleanup so long-running servers don't accumulate stale
-- entries for every player id that ever connected.
local function cleanupSourceState(srcKey, session)
    if session and session.pollTimer then
        pcall(ClearTimeout, session.pollTimer)
        session.pollTimer = nil
    end
    honeypotHits[srcKey] = nil
    burstLoggedAt[srcKey] = nil
    moneyWindows[srcKey] = nil
    vehicleWindows[srcKey] = nil
    vehicleLoggedAt[srcKey] = nil
    for _, base in ipairs(HONEYPOT_BASES) do
        lastHoneypot[srcKey .. '|' .. base .. ':' .. eventHash(base)] = nil
    end
    for k in pairs(moneyLoggedAt) do
        if k:sub(1, #srcKey + 1) == srcKey .. '|' then moneyLoggedAt[k] = nil end
    end
end

AddEventHandler('playerDropped', function(reason)
    local src = source
    local srcKey = tostring(src)
    local session = sessions[srcKey]
    if pendingJoins[srcKey] then flushPendingJoin(srcKey) end
    sessions[srcKey] = nil
    cleanupSourceState(srcKey, session)
    if session and session.license and licenseToSource[session.license] == srcKey then
        licenseToSource[session.license] = nil
    end
    if Config.LogSessions then
        local identifiers = collectIdentifiers(src)
        local logsLicense = false
        for _, t in ipairs(Config.LogIdentifierTypes or {}) do
            if t == 'license' then logsLicense = true end
        end
        if logsLicense and session and session.license and not identifiers.license then
            identifiers.license = session.license
        end
        appendIncident({
            type = 'session_drop',
            severity = 'info',
            source = src,
            playerName = session and session.name or playerNameOf(src),
            identifiers = identifiers,
            durationSeconds = session and (os.time() - session.joinedAt) or nil,
            message = 'Player dropped: ' .. tostring(reason),
        }, { downgradeIfTrusted = false })
    end
end)

-- -------------------------------------------------------------------- status
local function chatOrPrint(src, text)
    print(text)
    if src and src > 0 then
        pcall(TriggerClientEvent, 'chat:addMessage', src, { args = { '[blink-companion]', text } })
    end
end

RegisterCommand('sessionstatus', function(src)
    local active = 0
    for _ in pairs(sessions) do active = active + 1 end
    local updateText = ''
    if Config.UpdateCheck then
        if updateCache.latest and isNewerVersion(updateCache.latest, currentVersion()) then
            updateText = (' update=v%s AVAILABLE'):format(updateCache.latest)
        elseif updateCache.latest then
            updateText = (' update=up-to-date (v%s)'):format(updateCache.latest)
        else
            updateText = ' update=not-checked-yet'
        end
    end
    local partNow = storage.currentPart[os.date('!%Y-%m-%d')] or 1
    local curFile = partFileName(os.date('!%Y-%m-%d'), partNow)
    local curSt = storage.files[curFile]
    chatOrPrint(src, ('[blink-companion] framework=%s uptime=%ds incidents=%d (honeypots=%d) activeSessions=%d watched=%d file=%s (%dB) storage(persisted=%d pending=%d failed=%d) privacy(ip=%s ipDiscord=%s args=%s)%s'):format(
        BlinkFramework and BlinkFramework.name or 'standalone', os.time() - RESOURCE_STARTED_AT,
        counts.total, counts.honeypots or 0, active, #(Config.WatchedResources or {}), curFile,
        curSt and curSt.size or 0, storage.persisted, #storage.pending, storage.failed,
        Config.LogIpAddresses and 'on' or 'off', Config.DiscordSendIp and 'on' or 'off',
        Config.LogHoneypotArgs and 'on' or 'off', updateText))
end, true)

-- Purge today's incident parts (ACE-restricted; also via Discord bot).
RegisterCommand('sessionpurge', function(src)
    local n = purgeTodayIncidents()
    chatOrPrint(src, ('[blink-companion] purged %d incident part(s) for today; pending cleared.'):format(n))
end, true)

RegisterCommand('sessionrecent', function(src, args)
    local n = tonumber(args and args[1]) or 5
    if n < 1 then n = 1 elseif n > 20 then n = 20 end
    local startIdx = math.max(1, #ring - n + 1)
    if #ring == 0 then
        chatOrPrint(src, '[blink-companion] no incidents yet this resource uptime.')
        return
    end
    for i = startIdx, #ring do
        local p = ring[i]
        chatOrPrint(src, ('#%d [%s] %s player=%s (id %s) %s'):format(
            p.seq or i, string.upper(p.severity or 'info'), p.type or '?',
            p.playerName or p.resourceName or '?', tostring(p.source), truncate(p.message or '', 140)))
    end
end, true)
