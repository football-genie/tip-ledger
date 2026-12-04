# Tip ledger

Football Genie seals every published tip before kickoff and keeps every later change, withdrawal and result on
an append-only record that outside parties timestamp. This document is the specification: with it and the public
routes, anyone can check the record without trusting us. `verify-tip-ledger.mjs` in this repository implements
it (Node 20+, no packages).

## 1. What it proves, and what it does not

For every tip published since the ledger started:

- **It existed before kickoff, with these odds, this stake and this selection.** A salted fingerprint of the tip
  was in a checkpoint that two or three independent RFC 3161 timestamp authorities (FreeTSA, DigiCert, Sectigo)
  stamped before kickoff, and that OpenTimestamps anchors in Bitcoin a few hours later.
- **It was not edited or deleted afterwards without that showing.** Entries form a hash chain with a gap-free
  sequence; every checkpoint signs and stamps the head. Removing a losing tip, or changing it after kickoff, leaves
  a `withdraw` / `revise` entry, and the tip still counts at its last version sealed before kickoff.

Tips already published when the ledger started were sealed then (`source: backfill`): their state before that
moment is not covered.

The time window it cannot close: entries after the newest TSA-stamped checkpoint (normally minutes) could be
rewritten by someone with admin rights over the AWS account, who can also use the signing key. Everything under a
stamped checkpoint cannot be changed without breaking it. For the same reason "before kickoff" is judged only by
the stamped time of the checkpoint covering an entry, never by the entry's own `at` (§6).

If the recorder misses tips table writes (stuck longer than the stream's 24 hours, or switched off), the daily
reconcile appends what is missing as `source: reconcile` entries: sealed late, flagged, and an alarm.

It does **not** prove that tips were never sent somewhere else, that the odds were available at every bookmaker,
or anything about the record before the ledger started (that record is frozen as one fingerprint, §7). It is our
own record, timestamped by others: "sealed with a public timestamp before kickoff", "tamper-evident", not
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
  `tipRef = HMAC-SHA-256(key, "football-genie/tip-ledger/v2/tip-ref\n" + tipId)`, hex, with a key held in
  AWS KMS that nobody outside can use. The id itself appears only in the revealed record.
  The verifier checks that every reveal under one `tipRef` names the same tip.
  v1 entries (the ledger's first day, 2026-12-03) carry `tipId`; a tip first recorded under v1 keeps that id in
  later entries, so one tip never has two names.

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
  sealed then) or `reconcile` (a change the stream did not deliver, found by the daily check).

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
  Check with `ots verify` or by dropping it on opentimestamps.org (the "file" is the 32-byte digest).
- A checkpoint is written seconds after a change, or within 5 minutes when changes come in a burst (the stream
  handler seals at most once a minute; the schedule seals what it left).

An entry is **sealed at** the earliest TSA time (signature checked) of the first checkpoint with
`checkpoint.seq >= entry.seq` that has one; any later head commits to every earlier entry. Bitcoin block time
counts only when no TSA stamp checks out (it is good to about two hours). A TSA time whose signature was not
checked is not trusted.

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

When the ledger started (2026-12-03 21:30:57 UTC) it sealed the tips whose kickoff was still ahead (`publish`,
`source: backfill`) and wrote one `snapshot` entry (seq 36) for everything older: `count`, `cutoff` and
`sha256` of a file with one canonical line per tip (sealed fields + `result`; a legacy row without odds as
`{id, start_date, unsealable: true, item_sha256}`), sorted, newline-terminated. The file is
`pre-seal-snapshot-2026-12-03.jsonl` in this repository (18,002 lines, sha256
`a163acafe23e6063769d01e8bc97f3c65102d946f61eeca20b7e313dc7d9954b`): anyone can check that the pre-seal record was
not changed after the cutoff. That older record was not sealed at publication and is labelled "pre-seal".

## 8. Why the stream, not the writer

The ledger observes the published tips table rather than trusting any one program that writes to it. That:

- covers every writer, including old jobs and manual edits, with one consumer;
- turns any rewrite of a published tip into a visible ledger entry instead of a silent change;
- keeps the signing key and the stamps on AWS, separate from the prediction pipeline.

It does not see tips that never reach the published table; those were never shown to anyone, so there is nothing
public to prove. The prediction pipeline and the older tip jobs also refuse to write a tip at or after kickoff
(since 2026-12-04).

## 9. Routes (public, cached)

Base: `https://api.football-genie.com/o1-typescript-service`

| Route | |
|---|---|
| `GET /tip-ledger` | public key, head, latest checkpoint |
| `GET /tip-ledger/entries?from=&limit=` | entries (≤ 1000 per page, `next` for the next page) |
| `GET /tip-ledger/checkpoints?from=&limit=` | checkpoints with TSA replies and `.ots` (≤ 50 per page) |
| `GET /tip-ledger/tips/{tip}` | one tip by `tipRef` (or by tip id once it may be revealed: before that a tip id answers 404, so ids cannot be probed): entries, covering checkpoints, the chain between, our verdict, `complete` |

```
node verify-tip-ledger.mjs --api https://api.football-genie.com/o1-typescript-service --bitcoin
node verify-tip-ledger.mjs --api https://api.football-genie.com/o1-typescript-service --tip <tipRef>
```

`--tip` fetches every entry from the tip's first one to the latest checkpoint, so a later change to the tip cannot
be left out of its proof.

