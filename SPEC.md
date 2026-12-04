# Tip ledger specification

Since 3 December 2026 Football Genie seals every tip as it is published, and keeps every later change, withdrawal
and result on an append-only record that outside parties timestamp; each tip's record shows whether its seal came
before kickoff. This document is the specification: with it and the public
routes, anyone can check the record without trusting us. `verify-tip-ledger.mjs` in this repository implements it
(Node 20+, no packages). The checker here is a copy; the copy Football Genie runs is kept identical.

## 1. What it proves, and what it does not

For every tip published since the ledger started:

- **It existed before kickoff, with these odds, this stake and this selection.** A salted fingerprint of the tip
  was in a checkpoint that two or three independent RFC 3161 timestamp authorities (FreeTSA, DigiCert, Sectigo)
  stamped before kickoff, and that OpenTimestamps anchors in Bitcoin a few hours later.
- **It was not edited or deleted afterwards without that showing.** Entries form a hash chain with a gap-free
  sequence; every checkpoint signs and stamps the head. Removing a losing tip, or changing it after kickoff, leaves
  a `withdraw` / `revise` entry, and the tip still counts at its last version sealed before kickoff.

Tips already published when the ledger started, with kickoff still ahead, were sealed then (`source: backfill`):
their state before that moment is not covered. That was a one-time start (§7). From then on a tip is sealed only
when it is published: no tip is ever sealed later by a backfill.

The time window it cannot close: entries after the newest TSA-stamped checkpoint (normally minutes) could be
rewritten by someone with admin rights over the AWS account, who can also use the signing key. Everything under a
stamped checkpoint cannot be changed without breaking it. For the same reason "before kickoff" is judged only by
the stamped time of the checkpoint covering an entry, never by the entry's own `at` (§6).

If the recorder misses tips table writes (stuck longer than the stream's 24 hours, or switched off), the daily
reconcile  appends what is missing as `source: reconcile` entries: sealed late, flagged, and an alarm.

It does **not** prove that tips were never sent somewhere else, that the odds were available at every bookmaker,
or anything about the record before the ledger started (that record is frozen as one fingerprint, §7). It is our
own record, timestamped by others: say "sealed with a public timestamp before kickoff" / "tamper-evident", not
"independently verified".

## 2. Encoding

- **Canonical JSON**: object keys sorted by UTF-16 code unit, no whitespace, keys with `undefined` dropped,
  numbers as JavaScript's `JSON.stringify` prints them, strings JSON-escaped.
- **Hash**: SHA-256, lowercase hex.
- **Sealed tip** (`record`): the tips-table fields a bettor acts on, nothing else:
  `id, fixture_id (string), start_date (kickoff, as stored), league_id, season, category, name, odds,
  probability, bet_amount, rating, best_choice, reasoning_en_sha256` (SHA-256 of the English reasoning text).
  Missing values are `null` (strings as stored, numbers as numbers). Translations, bookmaker lists, `edge` and `winner` are not sealed.
- **Commitment**: `SHA-256("football-genie/tip-ledger/v1/commitment\n" + salt + "\n" + record)`, where `salt` is
  128 random bits (32 hex chars), new for every commitment. The salt stops anyone from recovering a locked tip
  before kickoff by hashing the few possible selections.

## 3. Entries

```
{ v: 2, seq, prev, kind, at, tipRef?, tipId?, fixtureId?, kickoff?, commitment?, result?, source?, snapshot? }
hash = SHA-256(canonical(entry))          // without the served `hash` and `reveal` fields
```

- **Naming the tip.** A tip id is a UUIDv5 of fixture, market, selection and kickoff, so anyone could try the few
  selections of a fixture and find a locked pick by its id. v2 entries therefore name a tip by
  `tipRef = HMAC-SHA-256(key, "football-genie/tip-ledger/v2/tip-ref\n" + tipId)`, hex, with a KMS key
  (`alias/tip-ledger-ref-<stage>`) nobody outside can use. The id itself appears only in the revealed record.
  The verifier checks that every reveal under one `tipRef` names the same tip.
  v1 entries carry `tipId`. The boundary is a seq, not a date: entries before the stage's first entry with `v: 2`
  are v1 (v1 publishes ran from the start, 2026-12-03 21:28 UTC, to about 2026-12-04 08:47 UTC; on 2026-12-04 the
  prod ledger had no v2 entry yet, dev's first is seq 52). A tip first recorded under v1 keeps that id in every later
  entry, of any version, so one tip never has two names. Its id is public once kickoff has passed: before that the
  summary route answers 404 to it, the by-day route leaves it out and tip payloads give it `ledgerRef: null`.

- `seq` starts at 1 and has no gaps. `prev` is the previous entry's `hash` (64 zeros for seq 1).
- `at` is when the change happened: the DynamoDB stream's ApproximateCreationDateTime (AWS clock). The stream is
  ordered per tip, not across tips (shards are read in parallel), so `at` may step back between entries of
  different tips. It is not trusted for "before kickoff"; the TSA time of the covering checkpoint is (§6).
- Kinds:
  - `publish`: a tip row appeared. Carries `commitment`.
  - `revise`: a sealed field changed (new odds, stake, selection, English text). New `commitment`.
  - `withdraw`: the tip row was deleted.
  - `result`: `winner` changed: `won`, `lost`, `void`, or back to `unsettled`.
  - `snapshot`: the record before the ledger (§7).
- `source`: `stream` (read off the tips table), `backfill` (tips already published when the ledger started,
  sealed then) or `reconcile` (a change the stream did not deliver, found by the daily reconcile that compares the tips table with the ledger).

The ledger reads the published tips table's change stream, so it records what users were actually shown, by
whatever wrote it: the prediction pipeline's sync, settlement, translation backfills, legacy jobs, or a manual edit.
No writer has to opt in, and none can skip it.

## 4. Reveal

Before the reveal, an entry shows its metadata (kind, times, fixture, kickoff, and so whether a tip was revised or
withdrawn) and the commitment, never the pick, odds or stake: paid tips stay paid. Each commitment's
`reveal: { record, salt }` is served:

- from **kickoff + 3 hours** once the tip is settled `won` or `lost` (it is public on the track record by then);
- otherwise (void, withdrawn, unsettled) from **kickoff + 14 days**, so a postponed match's old pick does not leak
  while the rearranged match is still ahead.

A reveal due by this rule and missing is an error for the verifier. Check: `commitment == SHA-256(domain \n salt \n record)`,
`record` is canonical, `record.start_date == kickoff`, and `record.id == tipId` (v1) / one tip id per `tipRef` (v2).

## 5. Checkpoints

```
checkpoint = { v: 1, ledger: "football-genie-tips", seq, head, at }
digest     = SHA-256(canonical(checkpoint))
```

- `head` must equal the hash of entry `seq`.
- `signature`: ECDSA P-256 over SHA-256(canonical(checkpoint)), DER, base64. Key: AWS KMS key that never leaves
  KMS; its public half is `publicKey` at `GET /tip-ledger`.
- `tsa[]`: RFC 3161 replies over `digest` (base64 DER TimeStampResp). Check each with
  `openssl ts -verify -digest <digest> -in reply.tsr -CAfile <root>` (OpenSSL 3+). Roots: DigiCert and Sectigo
  chain to roots in the usual system bundle; FreeTSA to https://freetsa.org/files/cacert.pem.
- `ots`: an OpenTimestamps proof (`.ots`) of `digest`: pending for a few hours, then upgraded to a Bitcoin block.
  Check with `ots verify` or by dropping it on opentimestamps.org: the stamped "file" is the canonical checkpoint
  JSON (`canonical(checkpoint)`, whose SHA-256 is `digest`), not the 32-byte digest. Without the file, a link
  `https://opentimestamps.org/?digest=<digest>&algorithm=SHA256&ots=<hex of the .ots>` checks it.
- A checkpoint is written seconds after a change, or within 5 minutes when changes come in a burst (the stream
  handler seals at most once a minute; the schedule seals what it left).

An entry is **sealed at** the earliest TSA time (signature checked) of the first checkpoint with
`checkpoint.seq >= entry.seq` that has one; any later head commits to every earlier entry. Bitcoin block time
counts only when no TSA stamp checks out (it is good to about two hours). A TSA time whose signature was not
checked is not trusted.

## 5a. Per-tip Bitcoin stamps

Since 4 December 2026 each new `publish` / `revise` entry's `commitment` is also stamped on its own with the public
OpenTimestamps calendars, a few minutes after it is recorded. `commitment = SHA-256(domain \n salt \n record)`, so
the stamped file is the **tip file**: `football-genie/tip-ledger/v1/commitment`, a newline, the salt, a newline and the
canonical record, as UTF-8 (no trailing newline). After the reveal (§4) anyone can drop the tip file and its `.ots` on
opentimestamps.org, which hashes the file itself; before it, `?digest=<commitment>&algorithm=SHA256&ots=<hex>` checks
the stamp without the pick.

- The stamp lives beside the entry, outside its hashed body: the chain is unchanged, and entries recorded earlier have
  none (a stamp made later would only show "later"; entries are never stamped afterwards).
- The proof is pending for a few hours, then upgraded to a Bitcoin block (block time: 20 minutes to a few hours after
  the entry). The TSA seal of §5 stays what dates an entry; the Bitcoin stamp is a second, independent record.
- A stamp's digest must equal the entry's `commitment`; the Bitcoin attestation's merkle root must equal the block's.

## 6. Counting rule

Per tip, in sequence order. A tip's kickoff never changes: `start_date` is part of the table key and of the tip
id, so a moved match is a new tip and the old one is withdrawn.

- **Sealed at**: the earliest verified TSA time of the first stamped checkpoint at or after the entry (Bitcoin block
  time + 2 hours when no TSA stamp verifies). Every before/after-kickoff decision uses it, never `at`.
- **Sealed before kickoff**: some commitment's sealed-at time is before `kickoff`. The version that counts is the
  last such commitment.
- **Changes**: every `revise`, `withdraw` or later `publish` (a deleted row put back) after the first commitment.
  One not sealed before kickoff is a change after kickoff (an unstamped one counts once kickoff has passed). It
  never replaces the counting version. A withdrawn tip keeps its result.
- **Result changes**: a `result` that differs from an earlier settlement (`lost` → `void`, `won` → `unsettled`, …)
  is reported (`resultChanges`). Re-grading is allowed but never silent.
- A tip with no commitment sealed before kickoff (published late, or stamped late) does not count as sealed.
- A tip sealed before kickoff, not withdrawn before kickoff, and without a `result` a day after kickoff is reported
  (`missingResult`); the record must account for every sealed tip.
- Every checkpoint's head must be an entry the chain contains, and the chain must reach the newest checkpoint:
  cutting entries off the end is an error even when the rest links.

## 7. Start of the ledger

A one-time script, run on 3 December 2026 when the ledger started, sealed tips whose kickoff was still ahead
(`publish`, `source: backfill`) and wrote one `snapshot` entry for everything older: `count`, `cutoff` and
`sha256` of a file with one canonical line per tip (sealed fields + `result`; a legacy row without odds as
`{id, start_date, unsealable: true, item_sha256}`), sorted, newline-terminated. The prod file is in this
repository under `pre-seal/`, so anyone can check that the pre-seal record was not changed after the cutoff.
That older record was not sealed at publication and must be labelled "pre-seal".

## 8. What the ledger records

The ledger reads the change stream of the table the published tips are served from, so it records what users
were actually shown, whatever wrote it: the prediction pipeline, settlement, translations or a manual edit. No
writer has to opt in, and none can skip it. Tips that were never published are not on it: there is nothing public
to prove about them.

Publishing refuses to write a fixture's tips at or after kickoff (since 2026-12-04). Before kickoff a fixture's
tips may still be replaced, which shows as `withdraw` and new `publish` entries.

## 9. Routes (public, cached)

| Route | |
|---|---|
| `GET /tip-ledger` | public key, head, latest checkpoint |
| `GET /tip-ledger/entries?from=&limit=` | entries (≤ 1000 per page, `next` for the next page) |
| `GET /tip-ledger/checkpoints?from=&limit=` | checkpoints with TSA replies and `.ots` (≤ 50 per page) |
| `GET /tip-ledger/tips/{tip}` | one tip by `tipRef` (or by tip id once it may be revealed: before that a tip id answers 404, so ids cannot be probed): entries, covering checkpoints, the chain between, our verdict, `complete` |
| `GET /tip-ledger/tips/{tip}/summary` | the same tip at a glance, without the chain: status, seal times, hours before kickoff, who stamped it, Bitcoin, `bitcoinStamp` (the shown version's per-tip stamp, §5a: `status` pending/anchored, `digest`, `block` {height, hash, time}, `ots` base64, `otsPath`, `filePath`; null before per-tip stamping), changes, result, `revealAt`, and `revealed` (the counting version's pick) once §4 allows; a v1 tip id answers 404 before kickoff |
| `GET /tip-ledger/tips/{tip}/ots?seq=` | the `.ots` of one version's commitment (§5a; default the version the summary shows), `application/octet-stream`, sent only to a request with `Accept: application/octet-stream`; 404 for versions without a per-tip stamp. Public before the reveal (it holds only the commitment) |
| `GET /tip-ledger/tips/{tip}/file?seq=` | the tip file of one version (§5a), `text/plain`, once the tip is revealed (§4); 404 before. SHA-256 of it = the commitment = the `.ots` digest |
| `GET /tip-ledger/fixtures?day=YYYY-MM-DD` | sealed tips by UTC kickoff day (2026-12-03 to today + 3): fixture, kickoff, teams, and each tip's ref and first seal time; never a pick; v1 tips only after kickoff |
| `GET /tip-ledger/stats` | head, newest stamp, the pre-seal record (snapshot entry), and `check`: the counts of the latest public daily check (its status file), null until there is one |

Tip payloads (`GET /tips/fixture/{id}`, `/tips/{id}`, `/tips/upcoming-tips`, `/tips`, `/daily-top-picks/get-picks`)
carry `ledgerRef` (the tip's ref; null for a pre-seal or not yet stamped tip, and for a v1 tip before kickoff) and
`sealedAt` (seal time of the version shown), from the ledger index . The routes above take any origin (CORS
`*`); entries, checkpoints and the proof route are throttled to 10 requests a second per stage.

```
node verify-tip-ledger.mjs --api https://<api>/o1-typescript-service --openssl /opt/homebrew/bin/openssl \
  --freetsa-ca cacert.pem --bitcoin
node verify-tip-ledger.mjs --api https://<api>/o1-typescript-service --tip <tipRef>
node verify-tip-ledger.mjs --api https://<api>/o1-typescript-service --public-key keys/tip-ledger-prod.pem \
  --snapshot pre-seal/tip-ledger-snapshot-prod-<cutoff>.jsonl --bitcoin --json
```

`--public-key` pins the signing key (the check fails when the API serves another; without it the API's key is
trusted). `--snapshot` checks the published pre-seal file against the snapshot entry (SHA-256 and line count).

`--tip` fetches every entry from the tip's first one to the latest checkpoint, so a later change to the tip cannot
be left out of its proof. It also fetches each version's per-tip `.ots` (§5a) and checks it is of that commitment
(with `--bitcoin`, against the block).

## 10. Keys

Checkpoints are signed with an AWS KMS key (`alias/tip-ledger-prod`) whose private half never leaves KMS. Its
public half is `keys/tip-ledger-prod.pem` in this repository and `publicKey` at `GET /tip-ledger`; the two must be
the same key. The key is never rotated in place: a new key would be published here beside the old one.
