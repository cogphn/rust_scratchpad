## ok what am I looking at?

a mini data collector (name pending). It's goal is to enable security researchers to collect Windows system telemetry while replaying threat actor techniques.

## ... but SIEMs and EDRs exist

I KNOW, but what if you didn't have one? So one time I had to grab some telemetry for a presentation, and my lab was ...between usable states... ; So anyway I knew the attack I wanted to replay, and I knew that the data would normally be really easy to get if I had a SIEM running, but in that moment it seemed really annoying that the shortest path to getting the data I wanted was:
 - provision resources
 - install a SIEM (likely elastic - no shade, elastic is GREAT)
 - configure an agent
 - move the agent over to the victim system, install it and troubleshoot it

I wanted something relatively simple to configure, that would work on freshly installed windows systems, that just kept security telemetry for me while I replay attacks.

## alright man, you do you I guess

I also kind of wanted to get more Rust exposure, so that was a motivator as well. In it's current state, the tool seems to run fine, but every now and again I'll run into strange bugs. I try to fix those as I go. I've been working on it part-time just for fun - if you have any ideas for features or know how to fix any of the billions of existing bugs - I'll be happy to hear those! 

## so you're saying I shouldn't run this in prod?

.....no.......no, friend; 

## what it collects

Everything ends up as rows in the `events` table of `cache.db` (an in-memory libsql db is flushed to disk every few seconds and on exit):

- **ETW providers** - whatever is listed in `etw_config.json` (see below). This is the part you configure.
- **Windows Event Log channels** - `Application`, `Microsoft-Windows-Sysmon/Operational`, `Security` (still hardcoded in `src/main.rs`; stored with `src = 'WELS'`).
- **Volatile snapshots** at startup - TCP connections (`NETCONN`), process list (`PROCLIST`), services (`SVCLIST`, `SVCLISTREG`).
- **Process starts** (`PROC`) - WMI `Win32_ProcessStartTrace` observer.

Each row has `ts`, `ts_type`, `src`, `host`, `context1..3` + their `contextN_attrib` labels, and `rawevent` (JSON).

## etw_config.json - ETW capture is config-driven

The ETW providers come from `etw_config.json` in the working directory, or the file named by `$ROBS_ETW_CONFIG`, or - if neither exists - the copy embedded in the binary (`src/rtevents/etwevents/config.rs`). No provider code is needed to add one.

Provider entry fields:

| field | required | meaning |
|---|---|---|
| `provider` | yes | ETW provider name (e.g. `Microsoft-Windows-Kernel-File`); used for display and to derive `src` |
| `guid` | yes | provider GUID, 8-4-4-4-12 hex |
| `parser` | yes | capture strategy. Only `generic` exists today |
| `enabled` | no (default `true`) | `false` keeps the entry in the file without starting it |
| `src` | no | value of the `events.src` column. Default `ETW_<PROVIDER_NAME_UPPERCASED>` |
| `ts_type` | no | value of `events.ts_type`. Default `etw_timestamp` |
| `event_ids` | no | ETW event-id filter (`ByEventIds`). Empty/omitted = no filter (firehose). Windows caps this at 64 ids |
| `event_names` | no | map of event id -> name, stored in `context3` (`context3_attrib = 'event_name'`); ids not in the map get `not_tracked` |
| `process_start_key` | no (default `false`) | sets `EVENT_ENABLE_PROPERTY_PROCESS_START_KEY` on the provider |

The `generic` parser records every event as `GenericEventRecord`: `src`/`ts_type` from config, `context1` = event id (`event_id`), `context2` = provider name (`provider_name`), `context3` = event name from `event_names` (`event_name`), and `rawevent` = the full event as JSON produced by ferrisetw's `EventSerializer` (requires the `serde` feature of ferrisetw in `Cargo.toml`):

    {"Event":{"QueryName":"example.com","QueryType":1,...}}

Field names in `rawevent` are the TDH/manifest property names, so they differ per provider (and from the old lowercase typed structs).

Shipped providers (`etw_config.json`):

| provider | src | event_ids | notes |
|---|---|---|---|
| Microsoft-Windows-DNS-Client | `ETW_MSWINDNS` | 11 ids | `process_start_key`, `event_names`, `ts_type = dnsevent_timestamp` |
| Microsoft-Windows-Windows Defender | `ETW_WIN_DEFENDER` | 101 + 1000-1015, 1116-1134, 1150-1152, 1160 (the ids the manifest defines in that range) | no `event_names` yet |
| Microsoft-Windows-TCPIP | `ETW_MSWINTCP` | 1002 | `process_start_key`, `ts_type = netevent_timestamp` |
| Microsoft-Windows-Kernel-Registry | `ETW_MSWINREG` | 1, 3, 5, 6 | `ts_type = regevent_timestamp` |
| Microsoft-Windows-Kernel-File | `ETW_MSWINFILE` | 26, 28, 30 | `ts_type = filevent_timestamp` |

Startup prints what was loaded, e.g.:

    [*] ETW config: 5 provider(s) enabled, 0 disabled, from etw_config.json

To add a provider: add an entry, run, look for that line and the row count under its `src`:

    python -c "import sqlite3;c=sqlite3.connect('cache.db');print(c.execute('select src,count(*) from events group by src').fetchall())"

To pause one without editing the rest: set `"enabled": false`. Config errors (bad guid, unknown `parser`, duplicate event ids, unknown fields) are reported when the ETW observer starts and that observer is not started (the rest of the app keeps running).

Notes:
- The old provider-specific ETW parsers (typed structs + `parser::*_to_er` + `parse_etw_*` callbacks) are still in the tree but unused; they are commented out in `src/rtevents/etwevents/mod.rs` for reference. `templates::*` and `parser::*_to_er` remain as dead code.
- `src/rtevents/etwevents/config.rs` holds the schema, validation and loading; `generic.rs` builds one ferrisetw `Provider` per enabled entry and does the generic capture.

## running and testing

    cargo run

needs an elevated shell - ETW sessions and the Event Log subscription fail with `Access is denied` otherwise.

    cargo test --bin robs

runs the unit tests (config parsing/validation, provider building); they need no admin rights and no live ETW session.
