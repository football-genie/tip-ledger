# Football Genie tip ledger: check it yourself

Since 3 December 2026, every tip [Football Genie](https://www.football-genie.com) publishes is **sealed** as it
goes out: outside timestamp services stamp it, each tip's record shows whether that happened before kickoff, and
every later change, withdrawal and result is added to the same public record. That record cannot be rewritten without the rewrite showing.

This repository lets anyone check that record without trusting us. It holds:

| File | What it is |
|---|---|
| `verify-tip-ledger.mjs` | The checker. One file, Node.js 20 or newer, no packages to install. |
| `SPEC.md` | The rules the checker follows: how entries, seals and the counting rule work. |
| `keys/tip-ledger-prod.pem` | Our public signing key. The checker refuses a ledger signed with any other key. |
| `pre-seal/…jsonl` | The 18,002 tips published before sealing started, frozen on 3 December 2026. |
| `status` branch | The result of the daily check this repository runs (`status/prod.json`). |

## What a seal shows, and what it does not

A seal shows **when** a tip was made: the tip, its odds, its stake and its selection existed before kickoff, and any
later change or withdrawal is on the record. The ledger counts each tip at its last version sealed before kickoff.

It does **not** show that a tip is good or that it wins. It does not show that tips were not also sent somewhere
else, or that the odds were available at every bookmaker. It is our own record, timestamped by others. Tips
published before 3 December 2026 were not sealed when they came out; they are frozen as one file (below), so they
cannot be changed from now on, but nothing proves what they looked like before that day.

## Quick start (about 2 minutes)

You need **Node.js 20+** and **OpenSSL 3+** (it checks the timestamp signatures).

- macOS: `brew install node openssl@3`. The `openssl` macOS ships is LibreSSL, which can't check these stamps, so pass
  `--openssl /opt/homebrew/opt/openssl@3/bin/openssl` (Apple Silicon) or `--openssl /usr/local/opt/openssl@3/bin/openssl`
  (Intel). Any OpenSSL 3 or newer works.
- Ubuntu / Debian: `sudo apt install nodejs openssl` (check `node --version` is 20 or newer)
- Windows: use WSL with Ubuntu

```sh
git clone https://github.com/football-genie/tip-ledger.git
cd tip-ledger
node verify-tip-ledger.mjs \
  --api https://api.football-genie.com/o1-typescript-service \
  --public-key keys/tip-ledger-prod.pem \
  --snapshot pre-seal/tip-ledger-snapshot-prod-2026-12-03T21-30-57-062Z.jsonl
```

On Linux add `--ca-bundle /etc/ssl/certs/ca-certificates.crt`. If OpenSSL 3 is not the first `openssl` on your
PATH, add `--openssl <path to it>`. Add `--bitcoin` to also check the Bitcoin anchors (asks blockstream.info).

The first line of the output is the answer: **`LEDGER OK`** or **`LEDGER FAILED`** with the reasons. Then a
summary like this:

```json
{
  "entries": 71,
  "tips": 70,
  "sealedBeforeKickoff": 40,
  "sealedAfterKickoff": 0,
  "preSeal": 30,
  "changedAfterKickoff": 0,
  "withdrawn": 0,
  "missingResult": 0
}
```

| Field | Meaning |
|---|---|
| `sealedBeforeKickoff` | Tips with a version stamped before kickoff. These are the sealed tips. |
| `sealedAfterKickoff` | Tips whose first stamp came after kickoff. They do not count as sealed. |
| `notYetStamped` | Tips not yet covered by a timestamp (normally only the last few minutes). |
| `preSeal` | Tips that appear only with a result (they were published before sealing started). |
| `changedAfterKickoff` | Tips changed or withdrawn after kickoff. They still count at their last version sealed before kickoff. |
| `withdrawn` | Tips that were removed (for example a match moved to another day). Withdrawn tips stay on the record. |
| `resultChanged` | Tips whose result was corrected after it was first settled. |
| `missingResult` | Sealed tips that still have no result a day after kickoff. |

## Check one tip

A tip's **reference** is the 64-character code in its page address on www.football-genie.com/sealed-tips (a keyed
fingerprint of the tip, not its commitment hash). A tip id (a UUID) works too, from the tip's kickoff on: before
kickoff only the reference answers, so the id can't be used to find a paid tip early. Then:

```sh
node verify-tip-ledger.mjs --api https://api.football-genie.com/o1-typescript-service \
  --public-key keys/tip-ledger-prod.pem --tip <reference>
```

The output starts with the whole record's check and summary, then that tip's own status. It fetches that tip and
every later entry up to the newest seal, so a later change to the tip cannot be left out. For tips published from
4 December 2026 it also checks the tip's own Bitcoin stamp (add `--bitcoin` to check the block too).

**Without our checker:** once a tip is revealed, download its file (`/file`) and its stamp (`/ots`) and drop both on
[opentimestamps.org](https://opentimestamps.org). Their site works out the file's fingerprint itself and finds it in
Bitcoin; nothing of ours runs. A fresh stamp says "pending" for a few hours, until it is in a block.
Before a tip is revealed you see when it was sealed but not the pick. The pick, odds and stake are shown 3 hours
after kickoff once the tip won or lost, otherwise 14 days after kickoff (so paid tips stay paid until the match is
over).

## Check the older tips file

The ledger's entry `snapshot` holds the fingerprint (SHA-256) and line count of the pre-seal file. `--snapshot`
checks the file against it. By hand:

```sh
shasum -a 256 pre-seal/tip-ledger-snapshot-prod-2026-12-03T21-30-57-062Z.jsonl
# a163acafe23e6063769d01e8bc97f3c65102d946f61eeca20b7e313dc7d9954b
wc -l pre-seal/tip-ledger-snapshot-prod-2026-12-03T21-30-57-062Z.jsonl
# 18002
```

## The daily check

`.github/workflows/daily-check.yml` runs the checker against the live ledger every day at 06:30 UTC and writes the
result to `status/prod.json` on the `status` branch (`git fetch origin status`, or open
https://raw.githubusercontent.com/football-genie/tip-ledger/status/status/prod.json). Its log is public under Actions. Football Genie's sealed tips
page shows the date and result of the latest check from that file.

## The data

| Route (base `https://api.football-genie.com/o1-typescript-service`) | |
|---|---|
| `GET /tip-ledger` | Public key, newest entry, newest seal |
| `GET /tip-ledger/entries?from=&limit=` | Every entry, up to 1000 per page (`next` gives the next page) |
| `GET /tip-ledger/checkpoints?from=&limit=` | Every seal with its timestamps, up to 50 per page |
| `GET /tip-ledger/tips/{reference}` | Everything needed to check one tip |
| `GET /tip-ledger/tips/{reference}/summary` | A short readable summary of one tip |
| `GET /tip-ledger/tips/{reference}/ots` | The tip's own Bitcoin stamp (`.ots`, OpenTimestamps), for tips published from 4 December 2026. Send `Accept: application/octet-stream` |
| `GET /tip-ledger/tips/{reference}/file` | The tip file that stamp covers, once the pick is revealed |
| `GET /tip-ledger/stats` | Counts since 3 December 2026 and the latest daily check |

All are public, read-only, and allow requests from any website (CORS). Please keep to a few requests per second.

## Found a problem?

Open an issue here, or write to info@football-genie.com. A failed check is a public event: we will explain it on
the sealed tips page.

## Licence

The checker is under the MIT licence (`LICENSE`). The specification and the data are under Creative Commons
Attribution 4.0 (`LICENSE-DATA`): use them freely, credit Football Genie.

18+. Football Genie's tips are analysis, not advice. Gambling can be addictive; play responsibly.
