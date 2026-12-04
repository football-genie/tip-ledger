# Football Genie tip ledger

Football Genie seals every published tip before kickoff. A salted fingerprint of each tip goes into an
append-only, hash-chained ledger, and each checkpoint of that ledger is stamped by independent RFC 3161 timestamp
authorities (FreeTSA, DigiCert, Sectigo) and anchored in Bitcoin through OpenTimestamps. If a tip were edited or
removed after kickoff, the ledger would show it.

This repository holds what you need to check that yourself, without trusting us:

| File | |
|---|---|
| `SPEC.md` | the format and the rules: what is sealed, how entries chain, when a pick is revealed, how tips are counted |
| `verify-tip-ledger.mjs` | the verifier: Node 20 or newer, no packages, recomputes every check |
| `pre-seal-snapshot-2026-12-03.jsonl` | every tip published before the ledger started, as it stood then |

## Check the whole ledger

```
node verify-tip-ledger.mjs --api https://api.football-genie.com/o1-typescript-service --bitcoin
```

It needs OpenSSL 3 or newer to check the timestamp signatures (on macOS: `brew install openssl@3`, then add
`--openssl /opt/homebrew/bin/openssl`). It prints `LEDGER OK` and a summary, or the list of what failed.

## Check one tip

```
node verify-tip-ledger.mjs --api https://api.football-genie.com/o1-typescript-service --tip <tipRef or tip id>
```

A pick stays hidden until 3 hours after kickoff once it is settled (14 days if it is void or withdrawn), so paid
tips stay paid. Before that you can still see that it was sealed and when.

## Check the record from before the ledger

The ledger started on 2026-12-03 at 21:30:57 UTC. Its entry 36 is a fingerprint of all 18,002 tips published
before then. Check that this file is the one it names:

```
shasum -a 256 pre-seal-snapshot-2026-12-03.jsonl
# a163acafe23e6063769d01e8bc97f3c65102d946f61eeca20b7e313dc7d9954b
```

and compare with the `snapshot.sha256` of entry 36 at
`https://api.football-genie.com/o1-typescript-service/tip-ledger/entries?from=36&limit=1`.
These older tips were not sealed when they were published, so we call them the pre-seal record.

## What it proves, and what it does not

It proves that each tip since the ledger started existed before kickoff with those odds, that stake and that
selection, and that it was not changed or deleted afterwards without that showing. It does not prove that the
odds were on offer at every bookmaker, or anything about tips from before the ledger beyond the snapshot above.
It is our own record, timestamped by others. Details in `SPEC.md`, section 1.

## License

MIT. See `LICENSE`.
