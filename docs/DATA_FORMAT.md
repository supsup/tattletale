# Tattletale data format

This is the contract every Tattletale version writes and the dashboard reads. The Python and
Java versions use the same database schema, compatible data objects and the same ordered
event contract, so either one can run against the same `data/` folder (one at a time; see
[The pid file](#the-pid-file)) and the one dashboard serves both.

The generated dashboard data uses **formatVersion 2**. The SQLite database remains
**schema 1**, with the additive heartbeat protocol-1 tables below. Existing inventory columns
and the dashboard contract are unchanged. These numbers are independent of the producer's `version` string;
this format change does not announce a new release or tag. Python and Java follow the same
contract below.

## The data folder

Both versions default to `<repo>/data/`. Everything in it is machine data and is git-ignored.

| File | What it is |
|---|---|
| `tattletale.db` | the SQLite database (WAL mode, so also `-wal` and `-shm` while running), mode 0600 |
| `tattletale.log` | the human-readable log, one line per event; rotated to `tattletale.log.1`, `.2`, ... |
| `tattletale.stdout` | optional login-agent capture of stdout and stderr; a separate diagnostic channel, not the dashboard's log source |
| `tattletale-data.js` | the dashboard's data, rewritten about once a minute, atomically (temp file and rename) |
| `tattletale.html` | a copy of `dashboard/tattletale.html`, refreshed on start whenever its bytes differ |
| `tattletale.pid` | the running watcher's pid |
| `tattletale.lock` | persistent file for the exclusive writer lock, created with mode 0600 |
| `startup-snapshots/` | saved readable versions: the first 4 MiB of each accepted file, full crontab text; accepted filesystem files are limited to 16 MiB and hashed completely |
| `tattletale-map.json` | optional; an old mac-watch JSON map, imported once into an empty database, never written |

Settings live in `<repo>/tattletale.env`, shared by both versions.

### Browser review state

The shared dashboard's `tattletale-review-v1` localStorage entry is separate from the data
folder and database. It contains `version: 1`, a `reviewedAt` UTC ISO timestamp with
milliseconds, and `observations`: JSON-encoded keys for program identity fields, startup
path/hash state, credential observations and log events from the last accepted page. This
snapshot lets a late identity or event reappear even when its original timestamp predates
the marker. Polling `lastSeen` and program PIDs are excluded from program identity keys.
These browser records can contain local paths and event details; treat browser storage as
private machine data too. Clearing it restores the full attention view. It is never written
to the database or `tattletale-data.js`, does not certify safety, and never suppresses a
non-loopback listener in the retained sample. Invalid or unavailable storage fails open to
all observations. Python and Java still emit the same existing format-2 projection.

## Database (schema 1)

The schema, exactly as created (`CREATE ... IF NOT EXISTS`):

```sql
CREATE TABLE IF NOT EXISTS schema_version(version INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS programs(
  exe TEXT PRIMARY KEY, first_seen TEXT, last_seen TEXT, user TEXT, first_pid INTEGER,
  first_args TEXT, parent TEXT, sha256 TEXT, size INTEGER, signer TEXT, team TEXT,
  signing_id TEXT);
CREATE TABLE IF NOT EXISTS sightings(
  id INTEGER PRIMARY KEY, time TEXT, pid INTEGER, exe TEXT, user TEXT, args TEXT, chain TEXT);
CREATE TABLE IF NOT EXISTS listeners(
  key TEXT PRIMARY KEY, exe TEXT, address TEXT, port INTEGER, command TEXT, pid INTEGER,
  user TEXT, args TEXT, chain TEXT, exposed INTEGER, present INTEGER, first_seen TEXT,
  last_seen TEXT);
CREATE TABLE IF NOT EXISTS credential_events(
  id INTEGER PRIMARY KEY, time TEXT, source TEXT, pid INTEGER, user TEXT, exe TEXT, args TEXT,
  chain TEXT);
CREATE TABLE IF NOT EXISTS startup_items(path TEXT PRIMARY KEY, hash TEXT, last_checked TEXT);
CREATE TABLE IF NOT EXISTS startup_versions(
  id INTEGER PRIMARY KEY, path TEXT, hash TEXT, copy_path TEXT, seen_at TEXT);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, time TEXT, kind TEXT, message TEXT);
CREATE TABLE IF NOT EXISTS heartbeat_schema(version INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS coverage_metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS collector_heartbeats(
  id INTEGER PRIMARY KEY, version INTEGER NOT NULL, collector TEXT NOT NULL, time TEXT NOT NULL,
  observed_count INTEGER, status TEXT NOT NULL, error TEXT, cadence_seconds REAL NOT NULL);
CREATE INDEX IF NOT EXISTS collector_heartbeats_time ON collector_heartbeats(collector,time);
CREATE INDEX IF NOT EXISTS programs_first_seen ON programs(first_seen);
CREATE INDEX IF NOT EXISTS sightings_time ON sightings(time);
CREATE INDEX IF NOT EXISTS sightings_exe ON sightings(exe);
CREATE INDEX IF NOT EXISTS listeners_first_seen ON listeners(first_seen);
CREATE INDEX IF NOT EXISTS credential_events_time ON credential_events(time);
CREATE INDEX IF NOT EXISTS startup_versions_seen_at ON startup_versions(seen_at);
CREATE INDEX IF NOT EXISTS events_time ON events(time);
```

Rules:

- `schema_version` holds one integer row, 1. `heartbeat_schema` holds one integer row, 1.
  Existing nonempty version tables are checked before WAL setup and schema extension;
  unsupported or ambiguous versions are refused. A writer adds the new tables/header to
  an existing schema-1 database without changing inventory or inventing historical coverage.
  The read-only review never performs this extension. Older writers can still use the
  inventory tables, but their silence in the heartbeat history cannot certify coverage.
- Every time is UTC ISO-8601 to the second with a `Z` (`2026-10-23T15:02:28Z`).
- `programs.exe` is the full executable path (spaces kept). Identity columns (`sha256`, `size`,
  `signer`, `team`, `signing_id`) are NULL until the identity worker has read the file.
  `signer` is the first codesign `Authority=` line (for example
  `Developer ID Application: Example Inc (ABCDE12345)`); `adhoc` for an ad-hoc signature;
  `signed, no authority` when codesign reports a signature with no authority and no ad-hoc
  marker; and text starting `unsigned or unreadable: ` when codesign fails. `sha256` holds
  `unreadable: <reason>` when the file could not be read, or the exact sentinel
  `not hashed: larger than 512 MB` when size exceeds 512 * 1024 * 1024 bytes.
- `listeners.key` is `<exe> <address>` with address `host:port` as lsof prints it (`*:8000`,
  `127.0.0.1:5173`, `[::1]:631`). `exposed` is 1 when the host is `*`, `0.0.0.0`, `[::]` or
  `::`: this is a legacy wildcard-binding flag, not a reachability result. `present` is 1
  when the last accepted listener sample contained the port and 0 after an accepted sample
  no longer contained it. A failed or partial sample does not mark it absent.
- `credential_events.source` is `ps` (seen in the process list) or `log` (caught from the
  unified log).
- `startup_items.path` is a file path, or the literal `crontab -l` for the user's crontab.
  `hash` is the SHA-256 of the content, except that an accepted absent crontab uses the
  existing `none` sentinel. An accepted empty crontab hashes the empty bytes instead.
  Fully enumerated persistent unreadability uses exactly `unreadable: permission-denied`,
  `unreadable: directory`, `unreadable: dangling-link`, `unreadable: symlink-loop`,
  `unreadable: not-a-regular-file` or `unreadable: file-too-large` for that filesystem entry.
  `startup_versions.copy_path` is the saved copy, or null for an unreadable-entry marker.
  File hashes cover the full accepted content (up to 16 MiB) even when the saved copy is capped at 4 MiB;
  crontab copies are saved in full. A marker never stands for invented copy bytes.
- Retention: rows of `sightings` older than `sightings_retention_days`, and of `events` and
  `credential_events` older than `retention_days`, are deleted hourly (0 keeps them forever).
  Heartbeats follow the existing event retention window. In that same transaction,
  `coverage_metadata.event_floor` records the greatest event-retention cutoff applied;
  review refuses a window beginning before it, even if retained boundary heartbeats exist.
  This watermark never moves backward when retention settings change. No new retention
  setting or schedule is introduced. `programs`, `listeners` and `startup_*` are never trimmed.

## Durable heartbeats and read-only review

`collector_heartbeats` records every completed polling cycle for `processes`, `listeners`,
`startup`, and `crontab`, and serviced three-second intervals of the `keychain` log-stream
worker. Each row has protocol `version: 1`, a UTC sample time, the collector's configured
`cadence_seconds`, `status` (`ok` or `degraded`), and a bounded error code or NULL.
`observed_count` is a nonnegative integer only for a wholly accepted observation; failed,
partial, ended, or unverifiable observations use NULL. Zero means an observed empty result.

Counts mean process records returned by the accepted process sample, distinct present
listener keys, filesystem startup entries, absent/present crontab (0/1, including an empty
but present crontab), and valid keychain records before notification/PID deduplication.
An unreadable filesystem marker keeps startup degraded with an unknown count. Existing
last-good inventory/baseline rules remain in force. Success heartbeats commit in the same
transaction as their inventory/events; a rollback cannot leave a healthy heartbeat behind.
A recoverable failed collection records a degraded heartbeat separately after rollback.
If the connection cannot persist progress, no healthy replacement row is invented.

The Python keychain worker selects stdout and stderr independently; Java owns one reader per
pipe, each with a bounded eight-chunk queue (64 KiB per chunk). Both have independent
EOF/failure reporting and a one-MiB stdout partial-record limit. The worker checks its own child and live reader before periodic
ok-zero heartbeats, and its current interval must contain no malformed or partial record.
Closed stdout is degraded even if the child remains alive; `available()==0` cannot establish
healthy idle coverage. Main-loop progress and the process-list credential fallback provide no
keychain credit. One initial, nonempty line beginning exactly `Filtering the log data using `
is the known macOS prelude. It is accepted once, before any other stdout evidence, and
provides no record count. Repeated/later preludes and arbitrary first non-JSON lines remain
malformed. Stderr is drained fairly, one bounded chunk per pipe per turn, retaining at most
4 KiB of diagnostic bytes in memory; it never becomes JSON record evidence. Invalid UTF-8/JSON, duplicate JSON fields, invalid record identities, and
unterminated records degrade that interval. Worker stalls create heartbeat gaps. Child exit
is degraded after buffered final records are drained; the existing confirmed-terminal
restart waits ten seconds, after the child and both owned pipes/readers are confirmed stopped.
Incomplete cleanup retains ownership, blocks restart, and stops the watcher with failure.
An unexpected Java worker/reader interrupt records degraded coverage and stops honestly.
A fixed five-second drain deadline after observed child exit cannot be renewed by diagnostic
traffic; it is checked between worker steps. Initial unavailable or zero-valid-record
nonzero-exit streams retain the existing process-only fallback, which cannot produce full
coverage. A mere idle read never restarts the child. A fresh successful interval can recover,
but cannot erase a failure already inside the requested review window.

Both CLIs accept the same minimal review command:

```sh
python3 python/tattletale.py --review --db /path/to/tattletale.db \
  --since 2000-01-01T00:00:00Z --until 2000-01-01T01:00:00Z
java -jar java/build/tattletale.jar --review --db /path/to/tattletale.db \
  --since 2000-01-01T00:00:00Z --until 2000-01-01T01:00:00Z
```

The window includes both endpoints, requires start < end, and uses exact UTC seconds with
`Z` (no local time, fractional seconds, offsets, or future end). Both window flags are
required with `--review`; using either without review or mixing review with `--report`,
`--query`, or `--show-settings` is a usage error before watcher setup. Python also rejects
`--review --hud` as a usage error before settings/DB access or JSON output. Review opens an
existing database read-only/query-only and uses one read transaction for schema, heartbeat,
and event evidence. It supports the actively running WAL writer and its committed rows.
Normal SQLite read locks/shared-memory bookkeeping may occur; review performs no application
DDL/DML, checkpoint, migration, copy, PID claim, dashboard publication, or missing-DB creation.
A database replacement detected across the read is refused. Writer commits after the read
snapshot begins belong to a subsequent review.

For each collector, review requires a healthy heartbeat inside the requested window and a
healthy start anchor: a heartbeat exactly at start, or the last prior heartbeat within its
grace. A degraded prior anchor requires recovery at/before the start of the new window.
Every in-window degraded row refuses review. Internal gaps must fit **both** adjacent rows'
grace, and the final in-window heartbeat must be fresh at the window end. Even a very short
window with no heartbeat inside is unverifiable. One early row cannot cover a whole hour.

Watcher polling intervals must be finite and between 0.5 and 3600 seconds. Constructors
validate before creating directories or opening a DB; the watcher CLI validates before
legacy migration. Invalid values are refused, not clipped. Read-only modes do not require
valid watcher-only interval settings.

Grace is `max(5, 2 * cadence_seconds + 2)` seconds. Process cadence is **twice** its configured
process interval, a minimal allowance for the serial shared polling loop. Listener/startup/
crontab cadence is `max(check interval, process interval) + process interval`. Derived cadence
can therefore reach 7200 seconds (maximum grace 14402), including a supported hourly
startup interval with default process interval: cadence 3603. Keychain cadence must remain
exactly three seconds; the wider polling bound cannot expand keychain grace.
Defaults give 14 seconds for processes, 8 for keychain, 68 for listeners, and 608 for
startup/crontab. This is a sampled coverage budget, not a hard bound on the whole loop:
a command may succeed within its own longer timeout while process coverage still has a
genuine gap. Slow commands, suspension, worker death, and clock discontinuities can
exceed these bounds and correctly refuse coverage. This is evidence of sampled collector
progress with bounded scheduling grace, not continuous OS capture or all-machine safety.

Results are shared JSON with `resultVersion: 1`, `since`, `until`, `outcome`, `eventCount`,
and `issues`. Only complete coverage with zero stored events yields `QUIET`. Complete
coverage with events yields `EVENTS`; this entrypoint does not filter kinds or apply baseline
rules. `REFUSED` has a NULL event count and issues naming the collector/error, for example:

```json
{"resultVersion":1,"since":"2000-01-01T00:00:00Z","until":"2000-01-01T01:00:00Z","outcome":"REFUSED","eventCount":null,"issues":[{"collector":"keychain","reason":"end-silence"}]}
```

Global evidence errors use `collector: null`. Missing legacy heartbeats, unsupported schema/
protocol versions, unknown collectors, unlocatable timestamps, future-stamped evidence,
discarded event history, malformed event evidence, and database/query failures still refuse.
For known protocol/collector rows with trustworthy times, heartbeat observation payloads
(count/status/error/cadence) are checked on every in-window row and the latest necessary
pre-window anchor. A malformed latest anchor refuses; review never falls back past it to
an older healthy row. A valid sample exactly at start supersedes that anchor. A superseded
old bad payload, or one strictly after the requested end, cannot poison an otherwise covered
recovered window. Java reads evidence in bounded 512-row keyset
pages ordered by signed SQLite rowid; Python streams its SQLite cursor. Both retain only
each collector's chronologically latest pre-window anchor and heartbeats inside the requested
window, sorting selected heartbeats by time and rowid before checking gaps. Event rows are
validated and counted without retaining their messages. Memory for old history is bounded;
heartbeat memory grows only with the requested window. Later insertion of an older sample
cannot replace a newer boundary anchor. All pages remain in the same read snapshot.
Exit status is 0 for QUIET/EVENTS and 2 for
REFUSED/usage errors. `coverage_guard` (Python) and `Coverage.guard` (Java) are the reusable
prerequisite for the later baseline/filter consumer; callers must hold one read-only snapshot
across the guard and any dependent event reads. Filtering cannot turn REFUSED into QUIET.

The historical guard is CLI-only. The browser since-reviewed view and the current-epoch
four-check `collectionHealth` dashboard object below remain unchanged; they do not consume
this durable five-collector window evidence. Browser wiring is a separate slice.

## The dashboard data file

`tattletale-data.js` assigns `window.TATTLETALE`, so the page can load it from disk.
This empty, newly started example is expanded for readability; the writer emits compact
JSON on one line:

```js
window.TATTLETALE = {
  "formatVersion": 2,
  "generatedAt": "2000-01-01T00:00:00Z",
  "version": "0.0.3",
  "pid": 4242,
  "collectionHealth": {
    "processes": {"lastAttempt":null,"lastSuccess":null,"status":"unknown","error":null},
    "listeners": {"lastAttempt":null,"lastSuccess":null,"status":"unknown","error":null},
    "startup": {"lastAttempt":null,"lastSuccess":null,"status":"unknown","error":null},
    "crontab": {"lastAttempt":null,"lastSuccess":null,"status":"unknown","error":null}
  },
  "publicationHealth": {"lastAttempt":null,"lastSuccess":null,"status":"unknown","error":null},
  "inventoryAsOf": "2000-01-01T00:00:00Z",
  "map": {"programs":{},"listeners":{},"credentials":[],"startup":{}},
  "log": []
};
```

JSON is written compactly (no spaces after `,` and `:`). Object-member order, including
top-level order, is not a byte-identity contract; this example is illustrative. Producers
also have their own generation time and pid. Consumers compare named fields and scalar
types, preserving array order. Startup keys are exported in codepoint-sorted path order;
historical database rowids are not rewritten or promised equal.

| Key | Shape |
|---|---|
| `formatVersion` | integer `2`, the generated-data contract version, independent of SQLite schema and producer version |
| `generatedAt` | envelope generation time; the page's Live/Stale state becomes Stale after 180 s, independently of collection health or the age of a cached inventory projection |
| `version` | the writer's version string, not the data format or SQLite schema version |
| `pid` | the writer's pid |
| `collectionHealth` | object with exactly `processes`, `listeners`, `startup`, `crontab`; each entry has the four fields below |
| `publicationHealth` | separate database/page-publication result with the same four fields; a fifth collector is not implied |
| `inventoryAsOf` | UTC ISO-8601 second with `Z` for the last complete successful database projection, or null before one exists |
| `map.programs` | object keyed by exe: `firstSeen`, `lastSeen`, `user`, `firstPid`, `firstArgs`, `parent`, and, only once known, `sha256`, `size`, `signer`, `team`, `signingId` |
| `map.listeners` | object keyed by listener key: `firstSeen`, `lastSeen`, `pid`, `command`, `bindScope`, `exposed` (legacy boolean), `user`, `args`, `chain`, `present` (boolean) |
| `map.credentials` | array, oldest first, the last 500: `time`, `pid`, `user`, `exe`, `args`, `chain`, `source` |
| `map.startup` | object: path to content hash, absent-crontab sentinel or supported unreadable-entry marker |
| `log` | up to the last 500 lines from the last 400,000 bytes of the configured event log, as strings; not `tattletale.stdout` |

An absent identity key means "not checked yet" (the page tests `"signer" in v`), which is
different from a present key with an empty value.

### Collection health

Every `collectionHealth` entry has exactly these fields:

| Field | Meaning |
|---|---|
| `lastAttempt` | UTC ISO-8601 second with `Z`, or null before this watcher has attempted the check |
| `lastSuccess` | UTC ISO-8601 second with `Z` for the last wholly successful accepted sample in this watcher epoch, or null before one succeeds |
| `status` | `unknown` before a completed result (including a first attempt in flight), `ok` after a wholly successful accepted sample, or `degraded` after failure/rejection or a committed unreadable startup marker |
| `error` | null or a bounded generic stage/reason/exit diagnostic; never raw stderr, an exception message, observed command arguments or a path |

The four entries cover the named polling checks only. They do not certify code-signing
identity work, the unified log stream, notifications, or the watcher as a whole. Health is
current-epoch state in the generated data, not durable audit history. Each watcher restart
resets all four entries to `unknown` with null timestamps and errors, even if the database
already contains inventory. Missing or unsupported health data is also shown as unknown,
never all-clear.

Starting an attempt updates `lastAttempt` without inventing a result: a first in-flight
attempt can have `status: "unknown"` and a non-null attempt time, with null success/error.
Later in-flight attempts retain the previous completed result until a new outcome exists.
If the page cannot load or render a refresh, it retains the last fully accepted file's
inventory, health and generation time, labels them last-known and shows a persistent load
error. That error is separate from both the retained collector result and file freshness;
it does not rewrite a past attempt as "not yet" or certify current observation.

### Database/page publication health

`publicationHealth` describes the save path independently of the four polling checks.
Its `lastAttempt` is the current save attempt; `lastSuccess` advances only after a complete
database flush, projection and atomic page replacement succeed. Its bounded `error` is
null, `collection-db` or `collection-io`. Like collector health, it starts unknown in each
watcher epoch. A successful complete database projection during load seeds a detached
cache and `inventoryAsOf`, without inventing a publication attempt or success. A recoverable
failure of that extra projection leaves the cache unavailable; fatal database disposition
still exits. No prior JavaScript file is used to recover inventory or health.

If a recoverable flush or projection fails, a cache permits a new envelope containing the
last complete inventory projection and **current** collector health, with publication
degraded/`collection-db`. `generatedAt` is new; `inventoryAsOf` remains the cached projection's
time. Repeated fallback writes never advance publication success. All displayed inventory
is labelled last-known during fallback, even if the independent collector entries are ok.
With no real cache, no empty inventory is invented and the old file remains unchanged.

Dirty last-seen updates remain pending after a rolled-back flush. They clear after COMMIT;
a later projection or page-write failure does not resurrect committed entries. A successful
recovery publishes the fresh projection and ok/new success. Success is serialized
tentatively and adopted in memory only after atomic replacement. A failed replacement
preserves the prior exact file and prior success, marks in-memory publication degraded/
`collection-io`, and reports failure; the failed write cannot publish its own diagnosis.
Atomic replacement guarantees whole-file visibility, not a joint SQLite/filesystem commit
or crash durability.

Older format-2 payloads missing both additive fields remain compatible. If either field is
present, both must be valid; malformed publication metadata is shown as unknown/incomplete,
never healthy. An ok publication requires a non-null projection time. Unknown publication
may have a real load projection time but no success. No wall-clock ordering guarantee is
inferred. A failed refresh retains the last fully accepted publication and projection
metadata with the same persistent load-error warning as the inventory.

### Accepted observations

A wholly successful accepted sample, including legitimate empty output, advances its success timestamp.
Failed commands, decoding errors and structurally partial samples degrade the affected
check and retain its last-good observation partition, baseline, mirrors and events.
They do not invent `UNLISTEN` or startup-removal events or consume the first successful
baseline. Retained values are **last-known**, not proof of a current observation. File
freshness is separate: a newly generated Live page can still report degraded or unknown
collection health. Polling intervals are unchanged; there is no added automatic retry.

Process collection requires both `ps` commands to succeed and their output to decode and
parse. An empty all-system process sample is degraded. Normal PID churn between the two
commands is allowed; their PID sets need not be identical. A valid absolute `ps comm`
path is kept as the stable process identity. A relative path, `/`, or a possible `ps`
display escape uses the raw kernel path bridge when available. A display-escaped path
without a valid bridge rejects the sample; a plain relative name retains the existing
fallback behavior. `/` is never a final executable identity. A listener missing from
the process snapshot requires a valid absolute raw bridge or escape-free comm fallback.

This is a source-based display policy, not a live-host measurement. Apple's
[`ps` source](https://github.com/apple-oss-distributions/adv_cmds/blob/main/ps/print.c)
uses `VIS_TAB | VIS_NL | VIS_NOSLASH`; its
[`vis` encoder](https://github.com/apple-oss-distributions/Libc/blob/main/gen/FreeBSD/vis.c)
can produce octal, meta and caret-control forms. A literal filename matching a possible
display form is ambiguous, so the raw bridge resolves it. Ordinary `app^2`, a trailing
`M-` or a literal `\q` is not itself a display escape. Bridge paths are already raw and
are not reinterpreted as display strings.

Startup filesystem entries and the literal `crontab -l` row are **independent observation
partitions**, each with its own health and first committed baseline. Both are attempted
on every scheduled startup cycle, filesystem first and crontab last, even if either fails.
A failed crontab retains its row/text while good file changes may commit; a failed directory
enumeration or transient file read retains the entire filesystem partition while good
crontab changes may commit. This replaces the earlier combined-sample rule.

A completely enumerated filesystem observation can commit a persistent unreadable-entry
marker while continuing to observe readable peers. Such a commit consumes its filesystem
baseline, but health is `degraded` with `startup-unreadable` and does not advance
`lastSuccess`. Crossing into or out of an unreadable marker is not itself a content-change
event. A→unreadable→A emits no `STARTUP~`; A→unreadable→B emits one, comparing B with the
most recent readable A copy. When there is no retained readable version, the first readable
content emits exactly one `STARTUP~` with `before: None`, its real saved after-copy and the
existing missing-copy diff diagnostic. This covers both a baseline unreadable item and an
item added later while unreadable. Repeating the same readable content adds no event; later
changed content compares against the retained readable copy. Recovery advances success once
the whole partition is readable.
A vanished listed file, broken or inaccessible source ancestor, I/O error or unknown/transient
read failure rejects that partition; it is not converted to a persistent marker. No
recursive directory scan is introduced, and an unreadable marker is never an all-clear.

Only positively established `ENOENT` is an optional missing entry or a known dangling
link. `ENOTDIR`, including `regular/x` and a link to that spelling, rejects the partition.
A positively established symlink loop in a target ancestor uses the symlink-loop marker;
a merely inaccessible or otherwise unknown ancestor still rejects the partition.

Final-entry metadata is established before opening. Known directories, including mode-000
directories, use the directory marker; FIFO, socket, device and other nonregular entries
use the nonregular marker. A final permission-denied regular file may be marked only when
metadata proves that entry rather than an inaccessible ancestor. A nonblocking open and
opened-handle type/identity checks reject replacement races; regular→FIFO must not block
the collector. An exactly-16-MiB regular file is accepted and hashed fully; a known larger
file gets `unreadable: file-too-large`, preserving readable peers. Growth or identity changes
while reading reject the partition, never a prefix hash passed off as complete content.
This does not bound delays from slow regular-file storage. Saved copies remain capped at
4 MiB; the filesystem read limit does not truncate accepted crontab text.

All eligible row/version/event changes share one database transaction. Mirrors and
baselines are adopted only after COMMIT. A database failure adopts neither eligible
partition and degrades affected eligible checks, preserving an independent collection
error on a partition that already failed. Changes use the codepoint-sorted union of old
and proposed paths, including removals; event arrays retain that order.

New saved copies are published only after their bytes are written. An existing copy must
match the expected saved bytes; a mismatched or symbolic-link copy rejects the sample and
is left untouched for operator review. A prepared copy may remain unreferenced after a
later database rejection. No copy cleanup or automatic repair is added. A sound connection
can recover on a later cycle after SQLite has already rolled back a failed transaction.
An uncertain or unusable connection is closed and treated as fatal: the watcher exits
nonzero with the original failure retained, rather than silently continuing with a closed
database. A restart is then required; this adds no automatic retry schedule.

### Accepted empty command results

These are explicit source-based policies, not observations from a live host collector:

- **lsof:** exit 0 with empty output is accepted when stderr is also empty. Exit 1 is
  accepted as empty only when **both** stdout and stderr are empty. Diagnostics, other
  statuses, nonempty output with exit 1, and structurally partial output degrade the check.
  The installed `lsof(8)` DIAGNOSTICS section says exit 1 covers errors as well as failed
  searches and describes diagnostics on stderr; exit 1 by itself is not absence proof.
  Exit-0 diagnostic output is rejected with `lsof-warning`, retaining last-known listeners.
  A host where lsof always warns, for example about an unreachable mount, therefore stays
  degraded by design; neither a warning allowlist nor an empty view certifies complete
  socket coverage. The page names the warning alongside either Live or Stale.
  On transition into that state, the existing `NOTE` kind records exactly
  `listeners collection degraded: lsof-warning`. Repeated identical warnings are deduplicated;
  raw stderr is not copied into this bounded note. No new event kind is introduced.
- **crontab:** a clean exit 0 with empty stdout is an existing empty crontab and uses
  SHA-256 of the empty bytes. Absence is accepted only with exit 1, empty stdout, and one
  anchored diagnostic line `no crontab for <username>`, optionally prefixed by `crontab: `,
  with no other diagnostics. That uses the existing `none` sentinel. An empty stderr on
  exit 1 is not accepted as absence. This narrow convention follows the ENOENT branch in
  Apple's [`list_cmd` source](https://github.com/apple-oss-distributions/cron/blob/main/crontab/crontab.c).
  Both command streams require valid UTF-8. Undecodable crontab bytes degrade that
  partition with `collection-parse` and retain its last-known values, even if those bytes
  form a valid crontab in another encoding. Arbitrary encodings are not supported;
  replacement decoding would hide a failed observation.

These checks reject detected errors and structural partial results. They cannot universally
detect a producer that silently returns well-formed but incomplete data.
The listener parser accepts file-descriptor boundaries as well as the selected process,
command and address fields: older lsof versions also emit descriptor fields for this
selection. An incomplete descriptor record rejects the whole sample. See the upstream
[field-output contract](https://github.com/lsof-org/lsof/blob/master/docs/manpage.md).

### Listener bind scope

`map.listeners[*].bindScope` is derived from the host in the existing SQLite
`listeners.address`; it adds no database column or migration. Its values are:

| Value | Host classification |
|---|---|
| `loopback` | IPv4 `127.0.0.0/8`, IPv6 loopback, or IPv4-mapped loopback, such as `127.23.4.5`, `::1`, `::ffff:127.0.0.1` |
| `wildcard` | star or an unspecified address: `*`, `0.0.0.0`, `::` |
| `non-loopback` | another valid explicit IP literal, such as `192.0.2.10`, `2001:db8::10`, or `fe80::1%fixture0` |
| `unknown` | missing or malformed host, or a name such as `localhost`; no DNS lookup is made |

Valid bracketed IPv6 forms are classified the same way. Malformed brackets, empty zone
identifiers and invalid IP literals remain unknown. The legacy `exposed` boolean continues
to mean wildcard binding only; false does not mean loopback. Neither bind scope nor that
boolean proves remote reachability, firewall behavior or network access. No network probe
is performed.

For legacy listener data, only an **absent** `bindScope` with boolean `exposed: true`
falls back to wildcard in the page. Explicit unknown or invalid scope stays unknown;
false does not imply loopback. This fallback does not make legacy collection health known.

## Log lines

```
<time>  <KIND padded to 9> <message>
```

Two spaces after the time; the kind is left-aligned in 9 characters, then one space. Each line
is also stored in `events(time, kind, message)`.

| Kind | Meaning | Notifies |
|---|---|---|
| `START`, `STOP` | the watcher started (`tattletale <version> pid <pid> db <path>`) or stopped | |
| `BASELINE` | first-run inventory: `programs: N recorded`, `listeners: ...`, `startup items: ...` | |
| `IMPORT` | the one-time JSON map import, with counts | |
| `NEW-PROG` | an executable ran for the first time after the baseline | |
| `IDENTITY` | its hash and signer, once read | |
| `UNSIGNED` | a new program with no named signer (unsigned or ad-hoc) | yes |
| `CREDENTIAL` | a credential helper seen in the process list | yes |
| `CRED-NET` | a git network helper caught from the unified log | yes |
| `PASSWORD` | the macOS password dialog (SecurityAgent), from the unified log | yes |
| `LISTEN` | a new listener without wildcard binding; its scope may be loopback, non-loopback or unknown | |
| `LISTEN!` | a new wildcard-bound listener; the retained legacy message is `EXPOSED on all interfaces ...`, not a reachability result | yes |
| `UNLISTEN` | a previously present listener is absent from an accepted sample (`stopped listening: <key>`); failed samples do not emit this | |
| `STARTUP+`, `STARTUP~`, `STARTUP-` | a startup item added, changed or removed; messages begin `added: <path> \| copy: ...`, `changed: <path> \| before: ... \| after: ...` (followed by a unified diff), `removed: <path> \| last copy: ...` | yes |
| `RETENTION` | rows trimmed by retention | |
| `NOTE` | a degraded but working state (for example no `log stream`) | |
| `ERROR` | a check failed; the watcher keeps going | |

Notifications are rate-limited to one per kind per minute. The page also understands
`CRED-LOG`, a kind older mac-watch logs used; current versions do not write it.
The existing log kinds are retained; collection health does not introduce a new event-kind
vocabulary. Startup additions, changes and removals require a committed observation of
their filesystem or crontab partition; a failed peer partition cannot invent removals.

## Settings

One name each, usable three ways; highest priority first:

1. a flag: `--keep-logs 5` (booleans also have `--no-<name>`)
2. an environment variable: `TATTLETALE_KEEP_LOGS=5`
3. a line in `<repo>/tattletale.env` (or `--config PATH`): `TATTLETALE_KEEP_LOGS=5`

Unknown names and malformed values are refused, never ignored. Names, types and defaults:
`log`, `db`, `map` (paths in `data/`), `process_interval` (3 s), `listen_interval` (30 s),
`startup_interval` (300 s), `notify` (true), `rotate_mb` (20), `keep_logs` (3),
`extra_startup` (none; colon-separated in env and file), `retention_days` (30),
`sightings_retention_days` (7).

## The pid file

Both writers first take a nonblocking, exclusive POSIX record lock on
`tattletale.lock` beside the database. One writer owns the data directory,
even if two database filenames differ. The lock spans migration, writer
construction, the watch loop and cleanup. Read-only commands do not take it.
Stop older versions before upgrading because they use only `tattletale.pid`.

The lock file stays in place. Its decimal pid is diagnostic and can outlive
the process. The operating system releases the lock when its owner exits,
including after an abrupt stop. Leave the file in place so each start locks
the same inode. Reserve the name for this purpose.

`tattletale.pid` sits next to the database and holds the watcher's pid. A start refuses while
a live Tattletale (either version) holds it, takes over a file whose pid is gone or belongs to
another program, and removes its own file on a clean stop. Empty or unparseable regular
PID-file content, including invalid UTF-8 bytes, is stale with a fixed diagnostic.
Unreadable content, dangling links and
failed identity observations do not authorize takeover. A complete new PID file is published
atomically, avoiding a truncate/write gap. The invalid-stale replacement `NOTE` is emitted
only after successful replacement. A failed replacement preserves the prior bytes, leaves
`pidFile` unset and emits no replacement note.
