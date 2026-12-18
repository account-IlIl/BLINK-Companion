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
  (`sysop:grantFunds:<your-suffix>`, `sysop:healSelf:<your-suffix>`, …) that
  no legitimate client ever fires. Menus/executors that blindly call server
  events trip them; the incident records the player, their configured
  identifiers, and the **invoking resource** (`GetInvokingResource()`), so
  you can see which script pulled the trigger. Repeat hits are throttled.
- **Resource-stop alerts** — logs when watched resources stop/start
  (put your anti-cheat here; stopping it before a screenshare is a classic
  tell). Note: a resource cannot reliably report its *own* stop, and planned
  restarts look the same as malicious ones — check context.
- **Session log** — join/drop records with duration and the identifiers you
  configure (default: `license` + `discord`). Timestamps line up with
  Blink's client-side timeline (Prefetch/BAM/crash-dump times) when staff
  rebuild an incident.
- **Optional Discord webhook** — off by default. When enabled, incidents
  post as embeds (player, invoking resource, event).
- **Zero tick loops** — purely event-driven, server-only code, no framework
  dependencies (no QBCore/ESX needed), fails soft on every handler.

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
   appended to `incidents.jsonl` inside the resource folder.

## Incidents

Every incident is one JSON line in `incidents.jsonl` (created next to
`config.lua`), for example:

```json
{"ts":1734528000,"type":"honeypot","severity":"high","source":7,"playerName":"TestPlayer","identifiers":{"license":"abc123","discord":"999"},"event":"sysop:grantFunds:<your-suffix>","invokingResource":"some-menu-resource","message":"Honeypot event fired by client (no legitimate resource fires this).","resource":"blink-companion"}
```

Types: `honeypot`, `resource_stop`, `resource_start`, `session_join`,
`session_drop`. Appends stop once the file exceeds
`Config.MaxIncidentFileBytes` (default 1 MiB) so it can't grow forever —
rotate or delete it manually. Incidents always hit the console (and the
webhook, if configured).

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
| `Config.MaxIncidentFileBytes` | `1048576` | Stop appending past this size |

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

## Support

Support Discord: https://ox0n.cloud

© 2026 ox0n. MIT licensed — see [LICENSE](LICENSE).
Not affiliated with Cfx.re, FiveM, or Rockstar Games.
