-- Blink Companion by ox0n — framework adapter layer.
-- WORK IN PROGRESS: results and functionality are not guaranteed.
--
-- Goal: the resource works with NO framework (standalone) and enriches its
-- incidents when one is present — ESX (es_extended), QBCore (qb-core), or
-- Qbox (qbx_core). Detection is by resource state, re-checked whenever a
-- framework resource (re)starts, so load order never matters. Every adapter
-- call is pcall-wrapped: a framework that is absent, still loading, or has a
-- different export shape degrades to "unknown" instead of erroring.
--
-- Adapter contract used by main.lua:
--   BlinkFramework.name          -> 'standalone' | 'esx' | 'qbcore' | 'qbox'
--   BlinkFramework.getInfo(src)  -> { framework, job, group } (any may be nil)
--   BlinkFramework.detect()      -> re-run detection (prints on change)

BlinkFramework = BlinkFramework or { name = 'standalone' }
local F = BlinkFramework
local coreObj = nil -- cached QBCore / ESX shared object

local function started(name)
    local ok, state = pcall(GetResourceState, name)
    return ok and state == 'started'
end

local unpackFn = table.unpack or unpack

local function safeCall(fn, ...)
    local args = { ... }
    local ok, a, b = pcall(function() return fn(unpackFn(args)) end)
    if ok then return a, b end
    return nil
end

local function esxInfo(src)
    local obj = coreObj
    if not obj then
        obj = safeCall(function() return exports['es_extended']:getSharedObject() end)
        if obj then coreObj = obj end
    end
    local xPlayer = obj and safeCall(obj.GetPlayerFromId, src) or nil
    if not xPlayer then return { framework = 'esx' } end
    local job = nil
    if type(xPlayer.job) == 'table' then job = xPlayer.job.name end
    return { framework = 'esx', job = job, group = xPlayer.group }
end

local function qbInfo(src)
    local qb = coreObj
    if not qb then
        qb = safeCall(function() return exports['qb-core']:GetCoreObject() end)
        if qb then coreObj = qb end
    end
    local info = { framework = 'qbcore' }
    if not qb or not qb.Functions then return info end
    local player = safeCall(qb.Functions.GetPlayer, src)
    if player and type(player.PlayerData) == 'table' then
        if type(player.PlayerData.job) == 'table' then info.job = player.PlayerData.job.name end
        if type(player.PlayerData.permission) == 'string' then info.group = player.PlayerData.permission end
    end
    if not info.group then
        for _, perm in ipairs({ 'god', 'admin' }) do
            if safeCall(qb.Functions.HasPermission, src, perm) then
                info.group = perm
                break
            end
        end
    end
    return info
end

local function qboxInfo(src)
    local info = { framework = 'qbox' }
    local player = safeCall(function() return exports.qbx_core:GetPlayer(src) end)
    if player and type(player.PlayerData) == 'table' then
        if type(player.PlayerData.job) == 'table' then info.job = player.PlayerData.job.name end
        if type(player.PlayerData.permission) == 'string' then info.group = player.PlayerData.permission end
    end
    if not info.group then
        local perm = safeCall(function() return exports.qbx_core:GetPermission(src) end)
        if type(perm) == 'string' then info.group = perm end
    end
    return info
end

function F.detect()
    local newName = 'standalone'
    if started('qbx_core') then
        newName = 'qbox'
    elseif started('qb-core') then
        newName = 'qbcore'
    elseif started('es_extended') then
        newName = 'esx'
    end
    if newName ~= F.name then
        F.name = newName
        coreObj = nil
        print(('[blink-companion] framework detected: %s'):format(newName))
    end
    return F.name
end

-- Economy snapshot from the live framework player object (in-memory only,
-- no DB): cash/bank/playtime/citizenid where the core exposes them.
function F.getEconomy(src)
    local econ = { framework = F.name }
    local ok = pcall(function()
        if F.name == 'qbcore' then
            local qb = coreObj or safeCall(function() return exports['qb-core']:GetCoreObject() end)
            if qb then coreObj = qb end
            local player = qb and qb.Functions and safeCall(qb.Functions.GetPlayer, src)
            local data = player and player.PlayerData
            if type(data) == 'table' then
                if type(data.money) == 'table' then
                    econ.cash = tonumber(data.money.cash)
                    econ.bank = tonumber(data.money.bank)
                end
                econ.citizenid = data.citizenid
                if type(data.metadata) == 'table' then
                    econ.playtimeMinutes = tonumber(data.metadata.playtime)
                end
            end
        elseif F.name == 'qbox' then
            local player = safeCall(function() return exports.qbx_core:GetPlayer(src) end)
            local data = player and player.PlayerData
            if type(data) == 'table' then
                if type(data.money) == 'table' then
                    econ.cash = tonumber(data.money.cash)
                    econ.bank = tonumber(data.money.bank)
                end
                econ.citizenid = data.citizenid
                if type(data.metadata) == 'table' then
                    econ.playtimeMinutes = tonumber(data.metadata.playtime)
                end
            end
        elseif F.name == 'esx' then
            local obj = coreObj or safeCall(function() return exports['es_extended']:getSharedObject() end)
            if obj then coreObj = obj end
            local xPlayer = obj and safeCall(obj.GetPlayerFromId, src)
            if xPlayer then
                econ.citizenid = xPlayer.identifier
                local bank = safeCall(function() return xPlayer.getAccount('bank') end)
                local cash = safeCall(function() return xPlayer.getAccount('money') end)
                if type(bank) == 'table' then econ.bank = tonumber(bank.money) end
                if type(cash) == 'table' then econ.cash = tonumber(cash.money) end
                local pt = safeCall(function() return xPlayer.getPlayTime and xPlayer.getPlayTime() end)
                econ.playtimeMinutes = tonumber(pt) or tonumber(xPlayer.playtime)
            end
        end
    end)
    if not ok then return { framework = F.name } end
    return econ
end

function F.getInfo(src)
    local ok, info = pcall(function()
        if F.name == 'esx' then return esxInfo(src) end
        if F.name == 'qbcore' then return qbInfo(src) end
        if F.name == 'qbox' then return qboxInfo(src) end
        return { framework = 'standalone' }
    end)
    if ok and type(info) == 'table' then return info end
    return { framework = F.name }
end

-- Re-detect whenever a framework resource starts (load-order proof), and once
-- at load for anything already running.
AddEventHandler('onResourceStart', function(resourceName)
    if resourceName == 'es_extended' or resourceName == 'qb-core' or resourceName == 'qbx_core' then
        F.detect()
    end
end)

AddEventHandler('onResourceStop', function(resourceName)
    if resourceName == 'es_extended' or resourceName == 'qb-core' or resourceName == 'qbx_core' then
        F.detect()
    end
end)

F.detect()
