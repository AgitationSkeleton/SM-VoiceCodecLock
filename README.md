# SM-VoiceCodecLock

A small SourceMod plugin that keeps a Source server's `sv_voicecodec` on a safe codec, so the server
can never tell its players' game clients to load the old CELT voice codec.

It works on any Source 1 game with SourceMod: Team Fortress 2, TF2 Classified, Open Fortress, CS:S,
HL2:DM, Fortress Forever, and others.

## Why

In December 2026 a remote code execution issue in Source 1 games was reported. The explanation that
circulated, which matches the engine code, is:

- When a client joins, the server sends `svc_VoiceInit` with a voice codec name and a sample rate.
- The client trusts it: `CClientState::ProcessVoiceInit` calls `Voice_Init(codec, sampleRate)`.
- For `vaudio_celt`, the client loads the old CELT codec at a sample rate the server chose. A
  malicious server can use that to overflow the client's voice buffers.

Only a server can send `svc_VoiceInit`, so this mainly matters for players joining an untrusted
server. The engine builds that message only from the `sv_voicecodec` cvar. If `sv_voicecodec` stays
on `steam` (the default in TF2 and most Source 1 games), the server never makes its players load
CELT.

This plugin makes sure it stays that way on your server. A leaked RCON password, a bad config line or
a rogue plugin can't switch the codec to CELT behind your back.

## What it does

- On every config execution (server start, map change) it sets `sv_voicecodec` to the locked value.
- It hooks `sv_voicecodec` and restores the locked value immediately when anything else changes it.
- It logs `BLOCKED sv_voicecodec change ...` to SourceMod's error log and tells in-game admins.
- It never kicks or bans anyone. It only restores the cvar and reports.
- Optional Discord report: if the server runs [SourceCord](https://github.com/johnqherman/SourceCord) and
  the [REST in Pawn](https://github.com/ErikMinekus/sm-ripext) extension, a blocked change is also
  posted to the webhook in SourceCord's config (`configs/sourcecord.cfg`, `"Discord"` >
  `"webhook_url"`). Reports are limited to one a minute. The URL is read from that file at runtime
  and never stored by this plugin. Without either, blocked changes are only logged.

## Install

1. Copy `plugins/voicecodec_lock.smx` to `addons/sourcemod/plugins/`, or build it yourself:
   `spcomp64 -i <sourcemod>/scripting/include scripting/voicecodec_lock.sp` (needs `ripext.inc`).
2. Change the map, or run `sm plugins load voicecodec_lock`. The plugin writes
   `cfg/sourcemod/voicecodec_lock.cfg` on first load.

## Settings

| Cvar | Default | Meaning |
|---|---|---|
| `sm_voicecodec_lock_enabled` | `1` | Enforce the codec |
| `sm_voicecodec_lock_value` | `steam` | Codec to keep: `steam`, `vaudio_opus` or `vaudio_speex`. `vaudio_celt` or any other value falls back to `steam` |
| `sm_voicecodec_lock_webhook` | `1` | Report blocked changes through SourceCord's webhook (needs REST in Pawn) |

Admin command: `sm_voicecodec_lock_status` shows the current and locked codec.

## What it does not do

- It doesn't protect players who join someone else's malicious server. Only Valve's client patch does
  that. Until then, players are safest on servers they trust.
- It doesn't patch the client or inspect network packets. It removes the one server-side setting this
  attack depends on.

## License

GPL-3.0. See `LICENSE`.
