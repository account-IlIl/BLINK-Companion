# BLINK-Companion by ox0n

<p align="center"><img width="180" alt="BLINK-Companion by ox0n" src="logo.png"></p>

Server-side companion for [Blink](https://github.com/account-IlIl/BLINK) PC-checks: honeypot events, resource-stop alerts, session/economy snapshots, alt-account linkage.

> **Work in progress.** Results and functionality are not guaranteed — incidents are leads for staff review, never auto-bans. Log-only by default.

## Install

1. Unzip into `resources/` — rename the folder to something neutral (the zip uses `session-core`; keep it or pick your own).
2. In a private cfg `exec`'d from `server.cfg` **before** the `ensure` line, add your secrets as convars (`set`, never `setr` — server-only, never sent to clients, never committed):

```
set blink_discord_bot_token "MT..."          # optional: enables Discord commands
set blink_discord_webhook "https://discord.com/api/webhooks/..."   # optional: log embeds
set blink_event_suffix "your-random-suffix"  # optional: unset = auto-randomized every start
set blink_trusted_identifiers "license:aaa,license:bbb"  # optional
set blink_discord_allowed_users "111,222"    # staff user ids for bot commands
set blink_discord_allowed_roles "333"        # optional
```

3. `ensure session-core` (your folder name) in `server.cfg`, restart the resource. Tuning lives in `config.lua` (commented).

## Detects

- **Honeypots** — fake admin/economy events no legit client fires; hits log player, args, and the invoking resource. Bursts escalate.
- **Money/vehicle anomalies** — large money deltas (QB/Qbox hook) and vehicle-spawn bursts.
- **Resource lifecycle** — watched anti-cheat resources stopping/looping; pattern watches catch ones you forgot to list.
- **Sessions** — join (once fully loaded, with economy snapshot), drop + duration, duplicate licenses, reconnect loops, renames.
- **Alt linkage** — same IP or Discord id across different licenses.
- **Self-checks** — restart-gap detection, startup update check (console banner when behind).

Works standalone, or enriches from ESX / QBCore / Qbox automatically (any load order). No tick loops, no client scripts, fails soft on everything.

## Discord logs

Create a webhook in your staff channel (channel gear → Integrations → Webhooks → Copy URL) and set `blink_discord_webhook` above. Incidents post as severity-coloured embeds; `Config.LogSessions = false` keeps the channel detections-only. Treat the URL like a password.

**Bot commands (optional):** create a bot in the Developer Portal, invite it with View Channel + Send Messages to one private staff channel, set `blink_discord_bot_token` + `Config.DiscordCommandChannelId`, allowlist yourself via `blink_discord_allowed_users`, restart. Then from Discord: `!status`, `!recent [n] [type]`, `!player <id|name>`, `!players`, `!help`. Fail-closed: nobody runs commands until allowlisted.

In-game (ACE `command.sessionstatus` / `command.sessionrecent`): `/sessionstatus`, `/sessionrecent [n]`.

Incidents also append to daily `incidents-YYYY-MM-DD.jsonl` in the resource folder, and re-emit as the server event `core:securityIncident`.

## Notes

- `config.lua` contains no secrets by design — everything sensitive is a convar above. If a credential ever leaks, rotate it (Bot → Reset Token; re-copy webhook URL).
- Client-side cheating with no server footprint (aimbots, ESP) is Blink's job, not this resource's — pair the two and correlate incidents against the Blink scan timeline.
- Renaming the folder + neutral metadata are mitigation, not invisibility: clients can always enumerate resource names.

## Support

Support Discord: https://ox0n.cloud

© 2026 ox0n. MIT licensed — see [LICENSE](LICENSE).
Not affiliated with Cfx.re, FiveM, or Rockstar Games.
