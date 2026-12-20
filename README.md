# BLINK-Companion by ox0n

**Server-side companion resource for [Blink](https://github.com/account-IlIl/BLINK) PC-checks.**
Honeypot events, resource-stop alerts, and session logging for FiveM
anti-cheat correlation.

Blink (the client-side detector) can't see a Lua executor calling server
events, a menu firing admin events, or someone stopping your anti-cheat
resource mid-session — but the server can. Blink Companion is the other half:
a standalone, event-driven FiveM resource that logs exactly those moments so
staff can correlate them with a Blink client-side scan timeline.

> **Work in progress.** BLINK-Companion is under active development.
> Detection results and functionality are **not guaranteed** — treat every
> incident as a lead for staff review to corroborate, never as automatic
> proof, and never as an auto-ban.

**Log-only by default.** It records incidents for staff review and never
kicks or bans anybody unless you explicitly turn it on in the config.

## Features

- **Honeypot events** — registers plausible admin/action event names
  (boring gameplay-sounding names like `economy:adjustBalance:<hash>`,
  `garage:spawnVehicle:<hash>`, … — each with its own hashed suffix) that
  no legitimate client ever fires. Menus/executors that blindly call server
  events trip them; the incident records the player, framework job/group,
  configured identifiers, the (truncated) arguments, and the **invoking
  resource** (`GetInvokingResource()`), so you can see which script pulled
  the trigger. Repeat hits are throttled, and **burst hits** (5 in 60s)
  escalate to a critical incident.
- **Economy anomalies** — large single money deltas and windowed positive
  money sums via the QBCore/Qbox money-change hook (inert on ESX/standalone,
  which have no equivalent core event). Spoof-guarded: a client firing the
  money event naming *another* player is ignored.
- **Vehicle-creation bursts** — player-created vehicles counted via
  `entityCreating`; spawn-menu shape logs at threshold (ambient/server
  vehicles ignored).
- **Resource lifecycle alerts** — watched resources (put your anti-cheat
  here; stopping it before a screenshare is a classic tell) log stop/start,
  rapid stops, and stop/restart loops. Resources matching watch-name
  patterns (`anticheat`, …) also log at info so you catch ones you forgot
  to list. Note: a resource cannot reliably report its *own* stop, and
  planned restarts look the same as malicious ones — check context.
- **Session intelligence** — tracking starts at `playerJoining` (real
  player id); join-related incidents are queued and flushed by economy
  polls (5s/15s/30s/1m/2m/5m/10m) as soon as the framework player object
  exists — deliberately poll-based, since listening on framework
  player-loaded events logs "was not safe for net" warnings in the
  console — so
  join embeds carry the real id and economy snapshot instead of the
  temporary connecting id with an empty player object. Join/drop with
  duration, **duplicate-license
  sessions** (same license on two player ids at once), **reconnect loops**,
  and license renames — with the identifiers you configure (default:
  `license` + `discord`). Timestamps line up with Blink's client-side
  timeline (Prefetch/BAM/crash-dump times) when staff rebuild an incident.
- **Economy snapshot** — incidents (and Discord embeds) carry the player's
  cash, bank, and playtime from the live framework player object, plus
  **vehicles owned** and **properties owned** counts fetched once per
  session via oxmysql (`player_vehicles`/`properties` on QB/Qbox,
  `owned_vehicles` on ESX). Everything fails soft to "unknown" without
  the framework/DB (`Config.EconomyInLogs`, `Config.EconomyDbLookup`).
  Money figures landing in Discord are staff-visible data — private
  channel only.
- **IP + alt-account linkage** — incidents record the player's IP
  (port stripped), and a connecting license that shares an IP — or a
  Discord id — with a *different* license logs an `alt_ip_shared` /
  `alt_discord_shared` incident naming the linked licenses. Household and
  shared IPs exist, so these are medium-severity leads to corroborate,
  never auto-actions. Discord embeds include the IP only when
  `Config.DiscordSendIp` is on — keep that channel staff-private.
- **Trusted-staff downgrading** — incidents from trusted framework groups,
  trusted identifiers, or trusted invoking resources are downgraded a
  severity notch (still logged), so staff testing doesn't bury real hits.
- **Framework-agnostic, core-aware** — works standalone with zero
  dependencies; detects ESX / QBCore / Qbox at runtime (any load order) and
  enriches incidents with job/group. Qbox wins over QBCore when both are
  present.
- **Optional Discord webhook** — off by default. When enabled, incidents
  post as severity-coloured embeds (critical can @mention a role).
- **Zero tick loops** — purely event-driven, server-only code, everything
  fails soft per handler.

## Framework support

| Setup | Detection | Enrichment | Economy hook |
|---|---|---|---|
| Standalone (no core) | — | identifiers only | inert |
| ESX (`es_extended`) | resource state | job + group | none (no core money event) |
| QBCore (`qb-core`) | resource state | job + permission (god/admin) | `QBCore:Server:OnMoneyChange` |
| Qbox (`qbx_core`) | resource state | job + permission | `qbx_core:server:onMoneyChange` |

Detection re-runs whenever a framework resource starts, so `ensure` order
in `server.cfg` doesn't matter. All adapter calls are `pcall`-wrapped — an
absent, loading, or differently-shaped framework degrades to "unknown",
never an error.

## Install

1. Copy the folder into your server's `resources/` **under a neutral name**
   — e.g. rename `blink-companion` to `session-core` or `core-session`
   (the release zip already uses `session-core`). Clients can enumerate
   resource names, so an obvious name like `blink-companion` under an
   `[ox0n]` folder is a billboard telling a cheater exactly what to look
   for. The code uses `GetCurrentResourceName()` throughout and works
   under any folder name; `ensure` lines must use the folder name you pick.
2. Add to `server.cfg` (with your chosen folder name):
   ```
   ensure session-core
   ```
3. Secrets go in `server.cfg` convars, **not** `config.lua` (see
   [Secrets & config exposure](#secrets--config-exposure) below — it has
   the exact copy-paste block). For the honeypot suffix specifically:
   either pin one via the `blink_event_suffix` convar, or leave it unset
   — a fresh suffix is auto-randomized every start, so event names dumped
   from a previous session never match the current run.
4. Add your anti-cheat (and any other critical resource) to
   `Config.WatchedResources`.
5. (Optional, for the `/sessionstatus` command in-game) grant the ACE:
   ```
   add_ace group.admin command.sessionstatus allow
   add_ace group.admin command.sessionrecent allow
   ```
6. Restart the resource. Incidents are written to the server console and
   appended to daily `incidents-YYYY-MM-DD.jsonl` files in the resource
   folder.

## Secrets & config exposure

Treat `config.lua` as **potentially public**: resource dumpers, file-read
exploits in *other* resources, host panels, and backups can all pull it.
The values that hurt most if leaked are the Discord bot token (full bot
control), the webhook URL (anyone can post), a pinned `EventSuffix`
(derives every honeypot event name), and staff identifiers/allowlists.
This resource's `config.lua` is server-only (never sent to clients), but
defense in depth costs nothing — **put secrets in convars instead**.
Convars set from `server.cfg` are server-side only and never replicated
to clients. In a private cfg that you `exec` from `server.cfg` (never
committed to git):

```
set blink_discord_bot_token "MT..."
set blink_discord_webhook "https://discord.com/api/webhooks/..."
set blink_event_suffix "your-random-suffix"
set blink_trusted_identifiers "license:aaa,license:bbb"
set blink_discord_allowed_users "111,222"
set blink_discord_allowed_roles "333"
```

There are deliberately **no `config.lua` fallbacks** for these values —
secrets exist only where you put them as convars. Unset convars simply
disable their feature (no webhook, no bot, empty allowlists fail closed);
an unset `blink_event_suffix` auto-randomizes on every start, so a dumped
name set expires at restart. The block above belongs in a private cfg
file `exec`'d from `server.cfg` **before** the `ensure <folder>` line,
never committed to git. If any credential was ever stored in (or leaked
from) `config.lua`, rotate it immediately (Discord Developer Portal →
Bot → Reset Token; re-copy the webhook URL) — a dumped token is a
compromised token.

## Incidents & logging

Every incident is one JSON line (schema v2) in a **daily** file —
`incidents-YYYY-MM-DD.jsonl` (UTC) inside the resource folder — also
printed to console, optionally posted to the webhook, retained in a
last-100 in-memory ring for `/sessionrecent`, and re-emitted as the server
event `core:securityIncident` for other resources to consume. Appends
to a day's file stop once it exceeds `Config.MaxIncidentFileBytes`
(default 1 MiB) so it can't grow forever — incidents still hit the
console/webhook/ring. Example:

```json
{"schema":2,"seq":41,"ts":1734528000,"tsIso":"2026-12-18T19:00:00Z","server":"FiveM server","type":"honeypot","severity":"high","source":7,"playerName":"TestPlayer","framework":"qbcore","job":"mechanic","identifiers":{"license":"abc123","discord":"999"},"event":"economy:adjustBalance:a3f9c1","invokingResource":"some-menu-resource","argsPreview":"120000, someone","message":"Honeypot event fired by client (no legitimate resource fires this).","resource":"blink-companion"}
```

Incident types: `honeypot`, `honeypot_burst`, `money_anomaly`,
`vehicle_burst`, `resource_stop`, `resource_start`, `resource_stop_loop`,
`duplicate_session`, `reconnect_loop`, `session_rename`, `session_join`,
`session_drop`, `alt_ip_shared`, `alt_discord_shared`,
`companion_restart_gap`.

## Updates

On every resource start (5 seconds in), the companion checks GitHub for the
latest BLINK-Companion release. The request is ETag-cached in `state.json`,
so restarts cost one cheap conditional request. If a newer version exists,
a banner prints in the server console (visible in txAdmin):

```
[blink-companion] ============================================================
[blink-companion] UPDATE AVAILABLE: v1.5.0 (you have v1.4.0)
[blink-companion] Download the new zip: https://github.com/account-IlIl/BLINK-Companion/releases
[blink-companion] ============================================================
```

`/sessionstatus` also reports the last known update state. Network or
parse failures are silent (enable `Config.Debug` to see them). Set
`Config.UpdateCheck = false` on air-gapped servers. Updating is just the
usual folder swap + restart — your `config.lua` and incident files live
outside the zip contents you replace, so copy your config over.

## Discord logs (webhook)

Every incident can also post to a Discord channel as an embed
(severity-coloured: info blue, medium orange, high red, critical dark red;
critical incidents can @mention a role). Setup takes a minute:

1. In Discord, open the staff-logs channel → **Edit Channel** (gear) →
   **Integrations** → **Webhooks** → **New Webhook**. Name it e.g.
   `Blink Companion`, pick the channel, **Copy Webhook URL**.
   (You need *Manage Webhooks* permission in that channel.)
2. In your private server.cfg (see Secrets above), add the convar —
   **not** in `config.lua`:
   ```
   set blink_discord_webhook "https://discord.com/api/webhooks/123.../abc..."
   ```
3. Optional: role pings on critical incidents — turn on Discord
   **Developer Mode** (Settings → Advanced), right-click the role →
   **Copy Role ID**, then set:
   ```lua
   Config.WebhookMentionRoleId = '123456789012345678'
   ```
4. Restart the resource (`restart <folder-name>` in the server console).
   That's it — incidents now mirror to Discord. Console and
   `incidents-*.jsonl` logging continue regardless.

Notes for staff:

- **Channel flood warning:** with the default `Config.LogSessions = true`,
  every join/drop also posts (blue embeds). For a detections-only channel,
  set `Config.LogSessions = false` — honeypots, bursts, money/vehicle
  anomalies, resource alerts and session anomalies still post.
- **Test it:** temporarily add any throwaway resource to
  `Config.WatchedResources` and restart that resource — a
  `resource_stop` embed should land in Discord within a second. Remove it
  from the list afterwards (or keep it — harmless).
- **Treat the webhook URL like a password.** Anyone holding it can post
  into the channel. Never commit a real URL to a public repo; keep it in
  your private server.cfg convar only, and rotate it in Discord if it leaks.
- **Troubleshooting:** nothing arrives → check the URL for stray
  whitespace/quotes and restart the resource after editing; incidents
  still appear in the server console either way, so compare console vs
  Discord to isolate whether it's the resource or Discord. Discord
  rate-limits webhooks per channel — on very busy servers consider
  `Config.LogSessions = false` first.

### Remote commands from Discord (bot)

Webhooks are one-way — they can't receive commands. For staff who aren't
in-game, the resource also polls **one** Discord channel through a bot
(REST only, no gateway) and answers prefix commands with embeds:

1. Discord Developer Portal (the `BLINK` app works) → **Bot** →
   **Reset Token** and copy it. Treat it like a password.
2. **OAuth2 → URL Generator**: scope `bot`, permissions *View Channel* +
   *Send Messages* (nothing more). Open the generated URL and invite the
   bot to your server.
3. Create a **private staff channel**, note its ID (Developer Mode on →
   right-click channel → Copy Channel ID), and grant the bot access to
   just that channel.
4. Channel ID goes in `config.lua` (`Config.DiscordCommandChannelId`);
   the token and allowlists are convars in your private server.cfg:
   ```
   set blink_discord_bot_token "MT..."        -- from step 1
   set blink_discord_allowed_users "456..."   -- staff user ids (right-click → Copy User ID)
   set blink_discord_allowed_roles "789..."   -- optional
   ```
5. Restart the resource. Commands are **fail-closed**: with empty
   allowlists nobody can run them. The bot ignores its own messages,
   polls every `Config.DiscordBotPollSeconds` (min 5s).

Commands (prefix configurable via `Config.DiscordCommandPrefix`):
`!status`, `!recent [n] [type]`, `!player <id|name>`, `!players`, `!help`.
`!player` replies include IP only when `Config.DiscordSendIp` is on.
Use a separate channel for commands vs. log posts if you want them apart
(the webhook can post to a different channel than the bot watches).

Staff commands (ACE-restricted, in-game or server console):

- `/sessionstatus` — framework, uptime, incident counts, active sessions
- `/sessionrecent [n]` — last *n* incidents (default 5, max 20) from the ring

## Config keys

| Key | Default | What it does |
|---|---|---|
| `blink_event_suffix` (convar) | unset | Per-server suffix for honeypot event names; unset = auto-randomized per start |
| `Config.HoneypotAction` | `'log'` | `'log'` \| `'kick'` \| `'ban'` (ban needs a `Config.BanPlayer(src, reason)` hook in your ban system, otherwise degrades to kick) |
| `Config.ActionReason` | — | Reason shown on kick/ban |
| `Config.HoneypotThrottleSeconds` | `10` | Min seconds between logged repeats of the same event per player |
| `Config.WatchedResources` | `{}` | Resources whose stop/start alerts you |
| `Config.LogIdentifierTypes` | `{license, discord}` | Identifier types written to incidents. Keep minimal. |
| `Config.LogIpAddresses` | `true` | Record player IP (port stripped) in local incidents |
| `Config.DiscordSendIp` | `true` | Include IP in Discord embeds — staff-private channel only |
| `Config.AltDetection` | `true` | Shared-IP / shared-Discord alt-account linkage incidents |
| `Config.EconomyInLogs` | `true` | Cash/bank/playtime (+ DB counts) in incidents and embeds |
| `Config.EconomyDbLookup` | `true` | Vehicles/properties counts via oxmysql (cached per session) |
| `Config.LogSessions` | `true` | Join/drop session records |
| `blink_discord_webhook` (convar) | unset | Discord webhook URL; unset = off |
| `Config.WebhookMentionRoleId` | `''` | Role @mentioned on critical incidents |
| `blink_discord_bot_token` (convar) | unset | Bot token for remote commands (unset = bot bridge off) |
| `Config.DiscordCommandChannelId` | `''` | Channel the bot polls for commands |
| `blink_discord_allowed_users` (convar) | unset | User ids authorized to run bot commands |
| `blink_discord_allowed_roles` (convar) | unset | Role ids authorized to run bot commands |
| `Config.DiscordCommandPrefix` | `'!'` | Command prefix |
| `Config.DiscordBotPollSeconds` | `10` | Bot poll interval (min 5) |
| `Config.MaxIncidentFileBytes` | `1048576` | Stop appending to a day's file past this size |
| `Config.ServerName` | `'FiveM server'` | Label written into every incident |
| `Config.UpdateCheck` | `true` | Startup check for a newer release (console banner) |
| `Config.Version` | `'1.4.2'` | Fallback version if fxmanifest metadata is unavailable (fxmanifest is source of truth) |
| `Config.LogHoneypotArgs` | `true` | Log truncated honeypot arguments |
| `Config.HoneypotBurstCount` / `WindowSeconds` | `5` / `60` | Burst escalation threshold |
| `Config.VehicleBurstThreshold` / `WindowSeconds` | `10` / `60` | Player-created vehicle burst |
| `Config.LargeMoneyDelta` | `250000` | Single positive money delta that logs (0 = off) |
| `Config.MoneyWindowThreshold` / `WindowSeconds` | `1000000` / `60` | Positive money window sum that logs (0 = off) |
| `Config.DuplicateSessionCheck` | `true` | Same license on two player ids at once |
| `Config.ReconnectLoopCount` / `WindowSeconds` | `5` / `300` | Join-loop detection per license |
| `Config.TrustedResources` | `{}` | Invoking resources downgraded to trusted |
| `Config.TrustedGroups` | `{god, admin, superadmin}` | Framework groups downgraded to trusted |
| `blink_trusted_identifiers` (convar) | unset | `kind:value` identifiers downgraded to trusted |
| `Config.WatchNamePatterns` | `{anticheat, anti-cheat, ac-resource}` | Name substrings watched at info level |
| `Config.EmitIncidentEvent` | `true` | Re-emit incidents as `core:securityIncident` |
| `Config.IncidentEventName` | `'core:securityIncident'` | Name of that integration event |
| `Config.AutoRandomizeSuffix` | `true` | Generate a fresh master suffix when `EventSuffix` is left at its default |

## Honest limitations

- **It cannot see pure client-side cheating** (memory aimbots, ESP,
  externals) until the player *acts* through the server. That's what
  [Blink](https://github.com/account-IlIl/BLINK) is for — the two are
  complements, not substitutes.
- **Client-visible resources can be fingerprinted.** Honeypots catch
  generic menus and executors that fire events blindly or probe dumped
  event lists; a targeted bypass that reads your config/suffix can avoid
  them. Per-server suffixes raise the cost. Stealth is mitigation, not
  invisibility: resource *names* are always enumerable by clients, which
  is why the install guidance renames the folder, `fxmanifest.lua` carries
  neutral metadata, honeypot names are hashed per-event, and staff
  commands/events use generic names. If the resource is stopped anyway,
  the next start logs a `companion_restart_gap` incident.
- **Log-only is a deliberate default.** A honeypot hit is strong evidence,
  but staff should still corroborate (Blink scan, context, invoking
  resource) before enforcing. Blink Companion evidence is for review,
  never automatic bans.
- **Privacy:** only the identifiers you configure are logged, plus the
  player IP when `Config.LogIpAddresses` is on (IP addresses are personal
  data in many jurisdictions — keep the Discord logs channel staff-only,
  set `Config.DiscordSendIp = false` to keep IPs off Discord, and erase
  incident files on request). This resource never reads chat or messages.

## Pairing with Blink

During a screenshare check: run the player through
[Blink](https://github.com/account-IlIl/BLINK) (its built-in **Staff Guide**
page has the player-facing instructions), then cross-check the
daily `incidents-*.jsonl` timestamps/identifiers from Blink Companion against the
Blink report timeline. A resource-stop or honeypot hit inside the same
window as a Blink detection is corroboration from two independent sides.
Other server resources can also subscribe to every incident via the
`core:securityIncident` server event (rename with
`Config.IncidentEventName`, disable with `Config.EmitIncidentEvent = false`).

## Support

Support Discord: https://ox0n.cloud

© 2026 ox0n. MIT licensed — see [LICENSE](LICENSE).
Not affiliated with Cfx.re, FiveM, or Rockstar Games.
