#!/usr/bin/env node
// Football Genie tip ledger verifier. Standalone: Node 20+, no packages, nothing from our code base.
// Spec: docs/tip-ledger.md. It trusts nothing we serve; every check is recomputed here.
//
//   node verify-tip-ledger.mjs --api https://api.example/o1-typescript-service          whole ledger
//   node verify-tip-ledger.mjs --api <base> --tip <tipRef|tipId>                         one tip, with every later
//                                                                                        entry up to the latest checkpoint
//   node verify-tip-ledger.mjs --file ledger.json                                        offline dump
//   options: --openssl <path>  OpenSSL 3+ that checks each TSA signature (`openssl ts -verify`); default: the
//                               first OpenSSL 3+ found. Without one, TSA times are not trusted and no tip
//                               counts as sealed before kickoff.
//            --freetsa-ca <pem> FreeTSA's root; default the copy pinned below (sha256 A6:37:9E:…:18:AA:BC,
//                               https://freetsa.org/files/cacert.pem). DigiCert/Sectigo use --ca-bundle
//                               (default /etc/ssl/cert.pem)
//            --public-key <pem> pin the ledger's key: fail when the API serves another one, and check every
//                               checkpoint signature against this file (otherwise the API's key is trusted)
//            --snapshot <file>  the published pre-seal file: its SHA-256 and line count must equal the ledger's
//                               snapshot entry (docs/tip-ledger.md §7)
//            --bitcoin          check OpenTimestamps Bitcoin attestations against blockstream.info
//                               (with --tip, also each version's own .ots, spec §5a)
//            --dump <file>      save what was fetched, for offline re-checks
//            --json             machine-readable report
import { createHash, createPublicKey, verify as verifySig } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// FreeTSA root CA (O=Free TSA, OU=Root CA, valid to 2041-03-07), as published at freetsa.org/files/cacert.pem.
const FREETSA_ROOT = `-----BEGIN CERTIFICATE-----
MIIH/zCCBeegAwIBAgIJAMHphhYNqOmAMA0GCSqGSIb3DQEBDQUAMIGVMREwDwYD
VQQKEwhGcmVlIFRTQTEQMA4GA1UECxMHUm9vdCBDQTEYMBYGA1UEAxMPd3d3LmZy
ZWV0c2Eub3JnMSIwIAYJKoZIhvcNAQkBFhNidXNpbGV6YXNAZ21haWwuY29tMRIw
EAYDVQQHEwlXdWVyemJ1cmcxDzANBgNVBAgTBkJheWVybjELMAkGA1UEBhMCREUw
HhcNMTYwMzEzMDE1MjEzWhcNNDEwMzA3MDE1MjEzWjCBlTERMA8GA1UEChMIRnJl
ZSBUU0ExEDAOBgNVBAsTB1Jvb3QgQ0ExGDAWBgNVBAMTD3d3dy5mcmVldHNhLm9y
ZzEiMCAGCSqGSIb3DQEJARYTYnVzaWxlemFzQGdtYWlsLmNvbTESMBAGA1UEBxMJ
V3VlcnpidXJnMQ8wDQYDVQQIEwZCYXllcm4xCzAJBgNVBAYTAkRFMIICIjANBgkq
hkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAtgKODjAy8REQ2WTNqUudAnjhlCrpE6ql
mQfNppeTmVvZrH4zutn+NwTaHAGpjSGv4/WRpZ1wZ3BRZ5mPUBZyLgq0YrIfQ5Fx
0s/MRZPzc1r3lKWrMR9sAQx4mN4z11xFEO529L0dFJjPF9MD8Gpd2feWzGyptlel
b+PqT+++fOa2oY0+NaMM7l/xcNHPOaMz0/2olk0i22hbKeVhvokPCqhFhzsuhKsm
q4Of/o+t6dI7sx5h0nPMm4gGSRhfq+z6BTRgCrqQG2FOLoVFgt6iIm/BnNffUr7V
DYd3zZmIwFOj/H3DKHoGik/xK3E82YA2ZulVOFRW/zj4ApjPa5OFbpIkd0pmzxzd
EcL479hSA9dFiyVmSxPtY5ze1P+BE9bMU1PScpRzw8MHFXxyKqW13Qv7LWw4sbk3
SciB7GACbQiVGzgkvXG6y85HOuvWNvC5GLSiyP9GlPB0V68tbxz4JVTRdw/Xn/XT
FNzRBM3cq8lBOAVt/PAX5+uFcv1S9wFE8YjaBfWCP1jdBil+c4e+0tdywT2oJmYB
BF/kEt1wmGwMmHunNEuQNzh1FtJY54hbUfiWi38mASE7xMtMhfj/C4SvapiDN837
gYaPfs8x3KZxbX7C3YAsFnJinlwAUss1fdKar8Q/YVs7H/nU4c4Ixxxz4f67fcVq
M2ITKentbCMCAwEAAaOCAk4wggJKMAwGA1UdEwQFMAMBAf8wDgYDVR0PAQH/BAQD
AgHGMB0GA1UdDgQWBBT6VQ2MNGZRQ0z357OnbJWveuaklzCBygYDVR0jBIHCMIG/
gBT6VQ2MNGZRQ0z357OnbJWveuakl6GBm6SBmDCBlTERMA8GA1UEChMIRnJlZSBU
U0ExEDAOBgNVBAsTB1Jvb3QgQ0ExGDAWBgNVBAMTD3d3dy5mcmVldHNhLm9yZzEi
MCAGCSqGSIb3DQEJARYTYnVzaWxlemFzQGdtYWlsLmNvbTESMBAGA1UEBxMJV3Vl
cnpidXJnMQ8wDQYDVQQIEwZCYXllcm4xCzAJBgNVBAYTAkRFggkAwemGFg2o6YAw
MwYDVR0fBCwwKjAooCagJIYiaHR0cDovL3d3dy5mcmVldHNhLm9yZy9yb290X2Nh
LmNybDCBzwYDVR0gBIHHMIHEMIHBBgorBgEEAYHyJAEBMIGyMDMGCCsGAQUFBwIB
FidodHRwOi8vd3d3LmZyZWV0c2Eub3JnL2ZyZWV0c2FfY3BzLmh0bWwwMgYIKwYB
BQUHAgEWJmh0dHA6Ly93d3cuZnJlZXRzYS5vcmcvZnJlZXRzYV9jcHMucGRmMEcG
CCsGAQUFBwICMDsaOUZyZWVUU0EgdHJ1c3RlZCB0aW1lc3RhbXBpbmcgU29mdHdh
cmUgYXMgYSBTZXJ2aWNlIChTYWFTKTA3BggrBgEFBQcBAQQrMCkwJwYIKwYBBQUH
MAGGG2h0dHA6Ly93d3cuZnJlZXRzYS5vcmc6MjU2MDANBgkqhkiG9w0BAQ0FAAOC
AgEAaK9+v5OFYu9M6ztYC+L69sw1omdyli89lZAfpWMMh9CRmJhM6KBqM/ipwoLt
nxyxGsbCPhcQjuTvzm+ylN6VwTMmIlVyVSLKYZcdSjt/eCUN+41K7sD7GVmxZBAF
ILnBDmTGJmLkrU0KuuIpj8lI/E6Z6NnmuP2+RAQSHsfBQi6sssnXMo4HOW5gtPO7
gDrUpVXID++1P4XndkoKn7Svw5n0zS9fv1hxBcYIHPPQUze2u30bAQt0n0iIyRLz
aWuhtpAtd7ffwEbASgzB7E+NGF4tpV37e8KiA2xiGSRqT5ndu28fgpOY87gD3ArZ
DctZvvTCfHdAS5kEO3gnGGeZEVLDmfEsv8TGJa3AljVa5E40IQDsUXpQLi8G+UC4
1DWZu8EVT4rnYaCw1VX7ShOR1PNCCvjb8S8tfdudd9zhU3gEB0rxdeTy1tVbNLXW
99y90xcwr1ZIDUwM/xQ/noO8FRhm0LoPC73Ef+J4ZBdrvWwauF3zJe33d4ibxEcb
8/pz5WzFkeixYM2nsHhqHsBKw7JPouKNXRnl5IAE1eFmqDyC7G/VT7OF669xM6hb
Ut5G21JE4cNK6NNucS+fzg1JPX0+3VhsYZjj7D5uljRvQXrJ8iHgr/M6j2oLHvTA
I2MLdq2qjZFDOCXsxBxJpbmLGBx9ow6ZerlUxzws2AWv2pk=
-----END CERTIFICATE-----
`;

const findOpenssl = (explicit) => {
  for (const bin of explicit ? [explicit] : ["openssl", "/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", "/usr/bin/openssl"]) {
    try {
      const v = execFileSync(bin, ["version"], { stdio: "pipe" }).toString();
      if (/^OpenSSL [3-9]/.test(v)) return bin;
    } catch {}
  }
  return undefined;
};

// ---------- canonical encoding (spec §2) ----------
export const canonicalJson = (value) => {
  if (value === null) return "null";
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v === undefined ? null : v)).join(",")}]`;
  switch (typeof value) {
    case "number":
      if (!Number.isFinite(value)) throw new Error("non-finite number");
      return JSON.stringify(value);
    case "string":
    case "boolean":
      return JSON.stringify(value);
    case "object":
      return `{${Object.keys(value)
        .filter((k) => value[k] !== undefined)
        .sort()
        .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`)
        .join(",")}}`;
    default:
      throw new Error(`unsupported ${typeof value}`);
  }
};
const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const ZERO = "0".repeat(64);
const COMMITMENT_DOMAIN = "football-genie/tip-ledger/v1/commitment";
const commitmentOf = (record, salt) => sha256(`${COMMITMENT_DOMAIN}\n${salt}\n${record}`);
const entryHash = (e) => {
  const { hash, reveal, ...entry } = e;
  return sha256(canonicalJson(entry));
};

// ---------- RFC 3161 reply (spec §4) ----------
const der = (buf, off) => {
  const tag = buf[off];
  let len = buf[off + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[off + 2 + i];
    hdr += n;
  }
  return { tag, start: off, end: off + hdr + len, value: buf.subarray(off + hdr, off + hdr + len) };
};
const kids = (n) => {
  const out = [];
  for (let o = 0; o < n.value.length; ) {
    const c = der(n.value, o);
    out.push(c);
    o = c.end;
  }
  return out;
};
export const parseTsaReply = (reply) => {
  const [statusInfo, token] = kids(der(reply, 0));
  const status = kids(statusInfo)[0].value[0];
  if ((status !== 0 && status !== 1) || !token) throw new Error(`TSA status ${status}`);
  const encap = kids(kids(kids(token)[1])[0])[2];
  const [eType, eContent] = kids(encap);
  if (eType.value.toString("hex") !== "2a864886f70d0109100104") throw new Error("not a TSTInfo");
  const tst = der(kids(eContent)[0].value, 0);
  const [, , imprint, , genTime] = kids(tst);
  const g = genTime.value.toString("latin1");
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\.\d+)?Z$/.exec(g);
  return {
    imprint: kids(imprint)[1].value.toString("hex"),
    genTime: new Date(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}${m[7] ?? ""}Z`).toISOString(),
  };
};

// ---------- OpenTimestamps (spec §5) ----------
const OTS_MAGIC = Buffer.concat([Buffer.from("\x00OpenTimestamps\x00\x00Proof\x00", "latin1"), Buffer.from("bf89e2e884e89294", "hex")]);
export const otsAttestations = (file) => {
  if (!file.subarray(0, OTS_MAGIC.length).equals(OTS_MAGIC)) throw new Error("bad .ots magic");
  let p = OTS_MAGIC.length;
  const byte = () => file[p++];
  const bytes = (n) => file.subarray((p += n) - n, p);
  const varuint = () => {
    let v = 0, s = 0, b;
    do { b = byte(); v += (b & 0x7f) * 2 ** s; s += 7; } while (b & 0x80);
    return v;
  };
  if (varuint() !== 1 || byte() !== 0x08) throw new Error("unsupported .ots");
  const digest = Buffer.from(bytes(32));
  const out = [];
  const op = (tag, msg, arg) =>
    tag === 0xf0 ? Buffer.concat([msg, arg]) : tag === 0xf1 ? Buffer.concat([arg, msg])
      : tag === 0x08 ? createHash("sha256").update(msg).digest()
      : tag === 0x03 ? createHash("ripemd160").update(msg).digest()
      : tag === 0x02 ? createHash("sha1").update(msg).digest()
      : (() => { throw new Error(`op ${tag}`); })();
  const item = (tag, msg) => {
    if (tag === 0x00) {
      const t = bytes(8).toString("hex");
      const payload = bytes(varuint());
      if (t === "0588960d73d71901") {
        let q = 0, h = 0, s = 0, b;
        do { b = payload[q++]; h += (b & 0x7f) * 2 ** s; s += 7; } while (b & 0x80);
        out.push({ kind: "bitcoin", height: h, merkleRoot: Buffer.from(msg).reverse().toString("hex") });
      } else if (t === "83dfe30d2ef90c8e") out.push({ kind: "pending", uri: payload.subarray(1).toString("utf8") });
      else out.push({ kind: "unknown", tag: t });
    } else {
      const arg = tag === 0xf0 || tag === 0xf1 ? Buffer.from(bytes(varuint())) : undefined;
      node(op(tag, msg, arg));
    }
  };
  const node = (msg) => {
    let tag = byte();
    while (tag === 0xff) { item(byte(), msg); tag = byte(); }
    item(tag, msg);
  };
  node(digest);
  return { digest: digest.toString("hex"), attestations: out };
};

// ---------- the checks ----------
export const verifyLedger = async ({ info, entries, checkpoints }, opts = {}) => {
  const errors = [];
  const warnings = [];
  const bySeq = new Map();

  const complete = !opts.partial || !!opts.requireLatest; // the served chain runs to the latest checkpoint
  // 1. Chain: gap-free from `start`, each prev = hash of the one before, each hash recomputed.
  const sorted = [...entries].sort((a, b) => a.seq - b.seq);
  const start = opts.partial ? sorted[0]?.seq ?? 1 : 1;
  sorted.forEach((e, i) => {
    if (e.seq !== start + i) errors.push(`gap: expected seq ${start + i}, found ${e.seq}`);
    const h = entryHash(e);
    if (h !== e.hash) errors.push(`seq ${e.seq}: hash mismatch`);
    const prev = i === 0 ? (start === 1 ? ZERO : undefined) : sorted[i - 1].hash;
    if (prev !== undefined && e.prev !== prev) errors.push(`seq ${e.seq}: prev does not link to seq ${e.seq - 1}`);
    bySeq.set(e.seq, { ...e, hash: h });
  });

  // 2. Reveals: commitment recomputed from the sealed record and its salt; the record names this tip.
  let revealed = 0;
  const refIds = new Map(); // tipRef -> tip id seen in its reveals
  for (const e of sorted) {
    if (!e.reveal) continue;
    revealed++;
    if (commitmentOf(e.reveal.record, e.reveal.salt) !== e.commitment) errors.push(`seq ${e.seq}: reveal does not match commitment`);
    const rec = JSON.parse(e.reveal.record);
    if (canonicalJson(rec) !== e.reveal.record) errors.push(`seq ${e.seq}: record not canonical`);
    if ((e.tipId !== undefined && rec.id !== e.tipId) || rec.start_date !== e.kickoff) errors.push(`seq ${e.seq}: record is for another tip or kickoff`);
    if (e.tipRef !== undefined) {
      // v2 names a tip by a keyed hash we cannot recompute; every reveal under one tipRef must name the same tip.
      const named = refIds.get(e.tipRef);
      if (named !== undefined && named !== rec.id) errors.push(`seq ${e.seq}: tipRef ${e.tipRef.slice(0, 12)}… revealed for two tips`);
      refIds.set(e.tipRef, rec.id);
    }
  }

  // 3. Checkpoints: digest, head = hash of the entry at seq (that entry must be served), signature, TSA, OTS.
  // A pinned key (--public-key) is the one trusted; the API's must be the same key.
  const spki = (pem) => createPublicKey(pem).export({ type: "spki", format: "der" }).toString("hex");
  let key;
  if (opts.publicKey) {
    key = createPublicKey(opts.publicKey);
    if (!info?.publicKey) errors.push("the API serves no public key to compare with the pinned one");
    else if (spki(info.publicKey) !== spki(opts.publicKey)) errors.push("the API's public key is not the pinned key (--public-key)");
  } else key = info?.publicKey ? createPublicKey(info.publicKey) : undefined;
  if (!key) errors.push("no public key: checkpoint signatures cannot be checked");

  // The pre-seal record (--snapshot): the published file must be the one the snapshot entry fingerprints.
  let snapshot;
  if (opts.snapshot) {
    const entry = sorted.find((e) => e.kind === "snapshot" && e.snapshot);
    if (!entry) (opts.partial ? warnings : errors).push("--snapshot: no snapshot entry in the served chain");
    else {
      const ok = entry.snapshot.sha256 === opts.snapshot.sha256 && entry.snapshot.count === opts.snapshot.lines;
      snapshot = { seq: entry.seq, ok, sha256: opts.snapshot.sha256, lines: opts.snapshot.lines };
      if (!ok)
        errors.push(
          `snapshot file does not match entry ${entry.seq}: sha256 ${opts.snapshot.sha256.slice(0, 12)}… / ${opts.snapshot.lines} lines, entry has ${entry.snapshot.sha256.slice(0, 12)}… / ${entry.snapshot.count}`,
        );
    }
  }
  const openssl = opts.openssl === false ? undefined : findOpenssl(opts.openssl);
  if (!openssl) warnings.push("no OpenSSL 3+: TSA signatures not checked, so no TSA time is trusted (pass --openssl)");
  let freetsaCa = opts.freetsaCa;
  if (openssl && !freetsaCa) {
    freetsaCa = join(mkdtempSync(join(tmpdir(), "tipledger-")), "freetsa.pem");
    writeFileSync(freetsaCa, FREETSA_ROOT);
  }
  const cps = [...checkpoints].sort((a, b) => a.checkpoint.seq - b.checkpoint.seq);
  const lastSeq = sorted.at(-1)?.seq ?? 0;
  const sealedAt = new Map(); // checkpoint seq -> earliest verified TSA time (else Bitcoin block time)
  for (const cp of cps) {
    const s = cp.checkpoint.seq;
    const body = canonicalJson(cp.checkpoint);
    if (sha256(body) !== cp.digest) { errors.push(`checkpoint ${s}: digest mismatch`); continue; }
    const at = bySeq.get(s);
    if (!at) {
      // A signed head the served chain does not reach: entries were cut off (or the page is partial).
      if (!opts.partial || s <= lastSeq) errors.push(`checkpoint ${s}: signs a head the served chain does not contain`);
      else errors.push(`checkpoint ${s}: the served chain stops at ${lastSeq}, before this checkpoint`);
      continue;
    }
    if (at.hash !== cp.checkpoint.head) { errors.push(`checkpoint ${s}: head is not the hash of entry ${s}`); continue; }
    if (key && !verifySig("sha256", Buffer.from(body), key, Buffer.from(cp.signature, "base64"))) { errors.push(`checkpoint ${s}: bad signature`); continue; }
    const times = [];
    for (const t of cp.tsa ?? []) {
      try {
        const reply = Buffer.from(t.reply, "base64");
        const parsed = parseTsaReply(reply);
        if (parsed.imprint !== cp.digest) { errors.push(`checkpoint ${s}: ${t.tsa} stamps another digest`); continue; }
        if (!openssl) continue;
        const f = join(mkdtempSync(join(tmpdir(), "tipledger-")), "reply.tsr");
        writeFileSync(f, reply);
        const ca = t.tsa === "freetsa" ? freetsaCa : opts.caBundle ?? "/etc/ssl/cert.pem";
        try {
          execFileSync(openssl, ["ts", "-verify", "-digest", cp.digest, "-in", f, "-CAfile", ca], { stdio: "pipe" });
          times.push(parsed.genTime);
        } catch (err) {
          errors.push(`checkpoint ${s}: ${t.tsa} signature does not verify (${String(err.stderr || err.message).trim().split("\n").pop()})`);
        }
      } catch (err) {
        errors.push(`checkpoint ${s}: ${t.tsa} token unreadable (${err.message})`);
      }
    }
    if (times.length) sealedAt.set(s, times.sort()[0]);
    else if (openssl) warnings.push(`checkpoint ${s}: no verified TSA stamp`);
    if (cp.ots) {
      try {
        const ots = otsAttestations(Buffer.from(cp.ots, "base64"));
        if (ots.digest !== cp.digest) errors.push(`checkpoint ${s}: .ots is for another digest`);
        for (const a of ots.attestations.filter((x) => x.kind === "bitcoin")) {
          if (!opts.bitcoin) continue;
          const hash = await (await fetch(`https://blockstream.info/api/block-height/${a.height}`)).text();
          const block = await (await fetch(`https://blockstream.info/api/block/${hash}`)).json();
          if (block.merkle_root !== a.merkleRoot) errors.push(`checkpoint ${s}: Bitcoin block ${a.height} does not match`);
          // Bitcoin block times can run up to two hours fast: used, with that slack, only when no TSA stamp checked out.
          else if (!sealedAt.has(s)) sealedAt.set(s, new Date(block.timestamp * 1000 + 2 * 3_600_000).toISOString());
        }
      } catch (err) {
        errors.push(`checkpoint ${s}: .ots unreadable (${err.message})`);
      }
    }
  }
  if (complete && info?.latestCheckpoint) {
    const latest = info.latestCheckpoint.checkpoint;
    if (!cps.some((c) => c.checkpoint.seq === latest.seq && c.digest === info.latestCheckpoint.digest))
      errors.push(`the latest checkpoint (${latest.seq}) is missing from the checkpoint list`);
  }
  if (!opts.partial && cps.length && cps.at(-1).checkpoint.seq < lastSeq)
    warnings.push(`entries ${cps.at(-1).checkpoint.seq + 1}–${lastSeq} are not under a checkpoint yet`);

  // 4. Per tip (spec §6): sealed before kickoff? changed or withdrawn after? result? reveal withheld?
  const cpSeqs = [...sealedAt.keys()].sort((a, b) => a - b);
  const sealTime = (seq) => {
    const c = cpSeqs.find((x) => x >= seq);
    return c === undefined ? undefined : sealedAt.get(c);
  };
  const now = opts.now ?? Date.now();
  const HOUR = 3_600_000;
  const tips = new Map();
  for (const e of sorted) {
    const key = e.tipRef ?? e.tipId;
    if (!key) continue;
    const t = tips.get(key) ?? { tip: key, kickoff: e.kickoff, entries: [] };
    t.entries.push(e);
    tips.set(key, t);
  }
  const report = [];
  for (const t of tips.values()) {
    // Same rules as the server's verdictOf (src/services/tip-ledger/publicView.ts): before/after kickoff is
    // decided by the seal time of the checkpoint covering an entry, never by the entry's own `at`.
    const ko = Date.parse(t.kickoff ?? "");
    const before = (seq) => sealTime(seq) !== undefined && Date.parse(sealTime(seq)) < ko;
    const commits = t.entries.filter((e) => e.commitment);
    const first = commits[0];
    const sealedBefore = commits.filter((e) => before(e.seq));
    const changes = t.entries.filter((e) => e !== first && (e.kind === "revise" || e.kind === "withdraw" || e.kind === "publish"));
    const late = changes.filter((e) => !before(e.seq) && (sealTime(e.seq) !== undefined || now >= ko));
    const resultChanges = [];
    let result;
    let settledOnce = false;
    for (const e of t.entries.filter((x) => x.kind === "result")) {
      if (settledOnce && e.result !== result) resultChanges.push(`${result}→${e.result}@${e.seq}`);
      result = e.result;
      if (e.result !== "unsettled") settledOnce = true;
    }
    const withdrawnBefore = t.entries.some((e) => e.kind === "withdraw" && before(e.seq));
    const winLoss = result === "won" || result === "lost";
    // Spec §4, with an hour of slack for caching: reveals that should be public by now.
    const revealDue = commits.length && (now >= ko + 14 * 24 * HOUR + HOUR || (winLoss && now >= ko + 4 * HOUR));
    const withheld = revealDue && complete ? commits.filter((e) => !e.reveal).map((e) => e.seq) : [];
    if (withheld.length) errors.push(`tip ${t.tip}: reveal withheld for seq ${withheld.join(",")}`);
    const revealedId = commits.map((e) => e.reveal && JSON.parse(e.reveal.record).id).find(Boolean);
    report.push({
      tip: t.tip,
      tipId: t.entries.find((e) => e.tipId)?.tipId ?? revealedId,
      kickoff: t.kickoff,
      status: !commits.length ? "pre-seal" : sealedBefore.length ? "sealed-before-kickoff" : sealTime(first.seq) ? "sealed-after-kickoff" : "not-yet-stamped",
      sealedAt: first ? sealTime(first.seq) : undefined,
      backfilled: first?.source === "backfill" || undefined,
      reconciled: t.entries.some((e) => e.source === "reconcile") || undefined,
      countingSeq: sealedBefore.at(-1)?.seq,
      changesAfterKickoff: late.map((e) => `${e.kind}@${e.seq}`),
      resultChanges,
      withdrawn: t.entries.filter((e) => e.kind !== "result").at(-1)?.kind === "withdraw",
      result,
      missingResult: sealedBefore.length > 0 && !withdrawnBefore && !result && now >= ko + 24 * HOUR ? true : undefined,
    });
  }
  const count = (s) => report.filter((r) => r.status === s).length;
  return {
    ok: errors.length === 0,
    errors,
    warnings,
    summary: {
      entries: sorted.length,
      checkpoints: checkpoints.length,
      tsaVerifiedCheckpoints: sealedAt.size,
      revealed,
      tips: report.length,
      sealedBeforeKickoff: count("sealed-before-kickoff"),
      sealedAfterKickoff: count("sealed-after-kickoff"),
      notYetStamped: count("not-yet-stamped"),
      preSeal: count("pre-seal"),
      backfilled: report.filter((r) => r.backfilled).length,
      changedAfterKickoff: report.filter((r) => r.changesAfterKickoff.length).length,
      resultChanged: report.filter((r) => r.resultChanges.length).length,
      reconciled: report.filter((r) => r.reconciled).length,
      withdrawn: report.filter((r) => r.withdrawn).length,
      missingResult: report.filter((r) => r.missingResult).length,
    },
    ...(opts.publicKey ? { publicKeyPinned: true } : {}),
    ...(snapshot ? { snapshot } : {}),
    tips: report,
  };
};

/** SHA-256 and line count of the pre-seal file, as the snapshot entry states them (one line per tip, "\n"-terminated). */
export const snapshotOf = (bytes) => ({ sha256: sha256(bytes), lines: bytes.reduce((n, b) => n + (b === 0x0a ? 1 : 0), 0) });

// ---------- per-tip OpenTimestamps (spec §5a) ----------
/**
 * Each version (publish / revise entry) of one tip may have its own .ots of its commitment. Checks that each served
 * proof is of that commitment and, with `bitcoin`, that its Bitcoin attestations match the blocks. A version without
 * one (recorded before per-tip stamping started) is listed as "none", not an error.
 */
export const checkTipStamps = async (api, tip, entries, { bitcoin = false, fetchImpl = fetch } = {}) => {
  const errors = [];
  const stamps = [];
  for (const e of entries.filter((x) => x.commitment)) {
    const res = await fetchImpl(`${api}/tip-ledger/tips/${encodeURIComponent(tip)}/ots?seq=${e.seq}&nocache=${Date.now()}`, {
      headers: { Accept: "application/octet-stream" },
      cache: "no-store",
    });
    if (res.status === 404) { stamps.push({ seq: e.seq, status: "none" }); continue; }
    if (!res.ok) { errors.push(`seq ${e.seq}: .ots HTTP ${res.status}`); continue; }
    try {
      const ots = otsAttestations(Buffer.from(await res.arrayBuffer()));
      if (ots.digest !== e.commitment) { errors.push(`seq ${e.seq}: .ots is for another digest than the commitment`); continue; }
      const blocks = ots.attestations.filter((a) => a.kind === "bitcoin").sort((a, b) => a.height - b.height);
      const stamp = { seq: e.seq, status: blocks.length ? "anchored" : "pending" };
      if (blocks.length && bitcoin) {
        const a = blocks[0];
        const hash = await (await fetchImpl(`https://blockstream.info/api/block-height/${a.height}`)).text();
        const block = await (await fetchImpl(`https://blockstream.info/api/block/${hash}`)).json();
        if (block.merkle_root !== a.merkleRoot) errors.push(`seq ${e.seq}: Bitcoin block ${a.height} does not match its .ots`);
        else Object.assign(stamp, { height: a.height, blockTime: new Date(block.timestamp * 1000).toISOString() });
      } else if (blocks.length) stamp.height = blocks[0].height;
      stamps.push(stamp);
    } catch (err) {
      errors.push(`seq ${e.seq}: .ots unreadable (${err.message})`);
    }
  }
  return { errors, stamps };
};

// ---------- fetching ----------
const getJson = async (url) => {
  // Bypass shared caches: the routes are cached separately, and a stale page next to a fresh one looks like tampering.
  const res = await fetch(`${url}${url.includes("?") ? "&" : "?"}nocache=${Date.now()}`, { cache: "no-store" });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return res.json();
};
const fetchAll = async (base, fromSeq = 1) => {
  // Info, then checkpoints, then entries: each read sees at least what the one before it saw.
  const info = await getJson(`${base}/tip-ledger`);
  const checkpoints = [];
  for (let from = fromSeq === 1 ? 0 : fromSeq; from !== undefined; ) {
    const page = await getJson(`${base}/tip-ledger/checkpoints?from=${from}&limit=50`);
    checkpoints.push(...page.checkpoints);
    from = page.next;
  }
  const entries = [];
  for (let from = fromSeq; from !== undefined; ) {
    const page = await getJson(`${base}/tip-ledger/entries?from=${from}&limit=1000`);
    entries.push(...page.entries);
    from = page.next;
  }
  return { info, entries, checkpoints };
};

const main = async () => {
  const args = process.argv.slice(2);
  const opt = (name) => {
    const i = args.indexOf(name);
    return i >= 0 ? args[i + 1] : undefined;
  };
  const api = opt("--api")?.replace(/\/+$/, "");
  const tip = opt("--tip");
  let data;
  let partial = false;
  let proof;
  if (opt("--file")) data = JSON.parse(readFileSync(opt("--file"), "utf8"));
  else if (api && tip) {
    // The proof only says where the tip starts: everything from there to the latest checkpoint is fetched and
    // checked, so a later change or withdrawal of this tip cannot be left out.
    proof = await getJson(`${api}/tip-ledger/tips/${encodeURIComponent(tip)}`);
    const firstSeq = Math.min(...proof.entries.map((e) => e.seq));
    data = await fetchAll(api, firstSeq);
    partial = true;
  } else if (api) data = await fetchAll(api);
  else {
    console.error("usage: verify-tip-ledger.mjs --api <base> [--tip <id>] | --file <dump.json>  [--public-key <pem>] [--snapshot <file>] [--openssl <path>] [--freetsa-ca <pem>] [--bitcoin] [--dump <file>] [--json]");
    process.exit(2);
  }
  if (opt("--dump")) writeFileSync(opt("--dump"), JSON.stringify(data));
  const result = await verifyLedger(data, {
    partial: partial || args.includes("--partial"),
    requireLatest: !!tip,
    openssl: args.includes("--no-openssl") ? false : opt("--openssl"),
    freetsaCa: opt("--freetsa-ca"),
    caBundle: opt("--ca-bundle"),
    bitcoin: args.includes("--bitcoin"),
    publicKey: opt("--public-key") ? readFileSync(opt("--public-key"), "utf8") : undefined,
    snapshot: opt("--snapshot") ? snapshotOf(readFileSync(opt("--snapshot"))) : undefined,
  });
  if (tip) result.tips = result.tips.filter((t) => t.tip === tip || t.tipId === tip);
  if (proof) {
    const own = await checkTipStamps(api, tip, proof.entries, { bitcoin: args.includes("--bitcoin") });
    result.errors.push(...own.errors);
    if (own.errors.length) result.ok = false;
    for (const t of result.tips) t.bitcoinStamps = own.stamps;
  }
  if (args.includes("--json")) console.log(JSON.stringify(result, null, 2));
  else {
    console.log(result.ok ? "LEDGER OK" : "LEDGER FAILED");
    for (const e of result.errors) console.log(`  error: ${e}`);
    for (const w of result.warnings.slice(0, 20)) console.log(`  warning: ${w}`);
    console.log(JSON.stringify(result.summary, null, 2));
    for (const t of tip ? result.tips : result.tips.filter((t) => t.status !== "sealed-before-kickoff" && t.status !== "pre-seal").slice(0, 50))
      console.log(JSON.stringify(t));
  }
  process.exit(result.ok ? 0 : 1);
};

if (import.meta.url === `file://${process.argv[1]}`) main().catch((err) => { console.error(err.message); process.exit(2); });
