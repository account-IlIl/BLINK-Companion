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
  (`sysop:grantFunds:<your-suffix>`, `admin:addMoney:<your-suffix>`, …) that
  no legitimate client ever fires. Menus/executors that blindly call server
  events trip them; the incident records the player, framework job/group,
  configured identifiers, the (truncated) arguments, and the **invoking
  resource** (`GetInvokingResource()`), so you can see which script pulled
  the trigger. Repeat hits are throttled, and **burst hits** (5 in 60s)
  escalate to a critical incident.
- **Economy anomalies** — large single money deltas and windowed positive
  money sums via the QBCore/Qbox money-change hook (inert on ESX/standalone,
  which have no equivalent core event).
- **Vehicle-creation bursts** — player-created vehicles counted via
  `entityCreating`; spawn-menu shape logs at threshold (ambient/server
  vehicles ignored).
- **Resource lifecycle alerts** — watched resources (put your anti-cheat
  here; stopping it before a screenshare is a classic tell) log stop/start,
  rapid stops, and stop/restart loops. Resources matching watch-name
  patterns (`anticheat`, …) also log at info so you catch ones you forgot
  to list. Note: a resource cannot reliably report its *own* stop, and
  planned restarts look the same as malicious ones — check context.
- **Session intelligence** — join/drop with duration, **duplicate-license
  sessions** (same license on two player ids at once), **reconnect loops**,
  and license renames — with the identifiers you configure (default:
  `license` + `discord`). Timestamps line up with Blink's client-side
  timeline (Prefetch/BAM/crash-dump times) when staff rebuild an incident.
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

1. Copy the `blink-companion` folder into your server's `resources/`
   (e.g. `resources/[ox0n]/blink-companion`).
2. Add to `server.cfg`:
   ```
   ensure blink-companion
   ```
3. Open `config.lua` and **change `Config.EventSuffix`** to your own random
   8–16 character suffix. The honeypot event names are derived from it —
   the public default is printed as a warning in the console until changed.
4. Add your anti-cheat (and any other critical resource) to
   `Config.WatchedResources`.
5. (Optional, for the `/blinkstatus` command in-game) grant the ACE:
   ```
   add_ace group.admin blinkcompanion.status allow
   ```
6. Restart the resource. Incidents are written to the server console and
   appended to daily `incidents-YYYY-MM-DD.jsonl` files in the resource
   folder.

## Incidents & logging

Every incident is one JSON line (schema v2) in a **daily** file —
`incidents-YYYY-MM-DD.jsonl` (UTC) inside the resource folder — also
printed to console, optionally posted to the webhook, retained in a
last-100 in-memory ring for `/blinkrecent`, and re-emitted as the server
event `blink-companion:incident` for other resources to consume. Appends
to a day's file stop once it exceeds `Config.MaxIncidentFileBytes`
(default 1 MiB) so it can't grow forever — incidents still hit the
console/webhook/ring. Example:

```json
{"schema":2,"seq":41,"ts":1734528000,"tsIso":"2026-12-18T19:00:00Z","server":"FiveM server","type":"honeypot","severity":"high","source":7,"playerName":"TestPlayer","framework":"qbcore","job":"mechanic","identifiers":{"license":"abc123","discord":"999"},"event":"sysop:grantFunds:<your-suffix>","invokingResource":"some-menu-resource","argsPreview":"120000, someone","message":"Honeypot event fired by client (no legitimate resource fires this).","resource":"blink-companion"}
```

Incident types: `honeypot`, `honeypot_burst`, `money_anomaly`,
`vehicle_burst`, `resource_stop`, `resource_start`, `resource_stop_loop`,
`duplicate_session`, `reconnect_loop`, `session_rename`, `session_join`,
`session_drop`.

Staff commands (ACE-restricted, in-game or server console):

- `/blinkstatus` — framework, uptime, incident counts, active sessions
- `/blinkrecent [n]` — last *n* incidents (default 5, max 20) from the ring

Grant in-game access with `add_ace group.admin blinkcompanion.status allow`
(same ACE covers both commands).

## Config keys

| Key | Default | What it does |
|---|---|---|
| `Config.EventSuffix` | `change-me-7f3a` | Per-server suffix for honeypot event names. **Change it.** |
| `Config.HoneypotAction` | `'log'` | `'log'` \| `'kick'` \| `'ban'` (ban needs a `Config.BanPlayer(src, reason)` hook in your ban system, otherwise degrades to kick) |
| `Config.ActionReason` | — | Reason shown on kick/ban |
| `Config.HoneypotThrottleSeconds` | `10` | Min seconds between logged repeats of the same event per player |
| `Config.WatchedResources` | `{}` | Resources whose stop/start alerts you |
| `Config.LogIdentifierTypes` | `{license, discord}` | Identifier types written to incidents. Keep minimal. |
| `Config.LogSessions` | `true` | Join/drop session records |
| `Config.WebhookUrl` | `''` | Discord webhook, empty = off |
| `Config.WebhookMentionRoleId` | `''` | Role @mentioned on critical incidents |
| `Config.MaxIncidentFileBytes` | `1048576` | Stop appending to a day's file past this size |
| `Config.ServerName` | `'FiveM server'` | Label written into every incident |
| `Config.LogHoneypotArgs` | `true` | Log truncated honeypot arguments |
| `Config.HoneypotBurstCount` / `WindowSeconds` | `5` / `60` | Burst escalation threshold |
| `Config.VehicleBurstThreshold` / `WindowSeconds` | `10` / `60` | Player-created vehicle burst |
| `Config.LargeMoneyDelta` | `250000` | Single positive money delta that logs (0 = off) |
| `Config.MoneyWindowThreshold` / `WindowSeconds` | `1000000` / `60` | Positive money window sum that logs (0 = off) |
| `Config.DuplicateSessionCheck` | `true` | Same license on two player ids at once |
| `Config.ReconnectLoopCount` / `WindowSeconds` | `5` / `300` | Join-loop detection per license |
| `Config.TrustedResources` | `{}` | Invoking resources downgraded to trusted |
| `Config.TrustedGroups` | `{god, admin, superadmin}` | Framework groups downgraded to trusted |
| `Config.TrustedIdentifiers` | `{}` | `kind:value` identifiers downgraded to trusted |
| `Config.WatchNamePatterns` | `{anticheat, anti-cheat, ac-resource}` | Name substrings watched at info level |
| `Config.EmitIncidentEvent` | `true` | Re-emit incidents as `blink-companion:incident` |

## Honest limitations

- **It cannot see pure client-side cheating** (memory aimbots, ESP,
  externals) until the player *acts* through the server. That's what
  [Blink](https://github.com/account-IlIl/BLINK) is for — the two are
  complements, not substitutes.
- **Client-visible resources can be fingerprinted.** Honeypots catch
  generic menus and executors that fire events blindly or probe dumped
  event lists; a targeted bypass that reads your config/suffix can avoid
  them. Per-server suffixes raise the cost.
- **Log-only is a deliberate default.** A honeypot hit is strong evidence,
  but staff should still corroborate (Blink scan, context, invoking
  resource) before enforcing. Blink Companion evidence is for review,
  never automatic bans.
- **Privacy:** only the identifiers you configure are logged. This resource
  never reads chat, messages, or anything beyond session identifiers and
  the events above.

## Pairing with Blink

During a screenshare check: run the player through
[Blink](https://github.com/account-IlIl/BLINK) (its built-in **Staff Guide**
page has the player-facing instructions), then cross-check the
`incidents.jsonl` timestamps/identifiers from Blink Companion against the
Blink report timeline. A resource-stop or honeypot hit inside the same
window as a Blink detection is corroboration from two independent sides.
Other server resources can also subscribe to every incident via the
`blink-companion:incident` server event (disable with
`Config.EmitIncidentEvent = false`).

## Support

Support Discord: https://ox0n.cloud

© 2026 ox0n. MIT licensed — see [LICENSE](LICENSE).
Not affiliated with Cfx.re, FiveM, or Rockstar Games.
