// Turns the checker's --json report into the small status file the sealed tips page reads.
// Usage: node scripts/write-status.mjs result.json status.json   (env RUN_URL, EXIT)
import { readFileSync, writeFileSync } from "node:fs";

const [input, output] = process.argv.slice(2);
let report;
try {
  report = JSON.parse(readFileSync(input, "utf8"));
} catch {
  report = { ok: false, errors: ["the checker did not produce a report"], warnings: [], summary: null };
}
const ok = report.ok === true && process.env.EXIT === "0";
writeFileSync(
  output,
  JSON.stringify(
    {
      checkedAt: new Date().toISOString(),
      ok,
      errors: report.errors?.length ?? 1,
      warnings: report.warnings?.length ?? 0,
      firstErrors: (report.errors ?? []).slice(0, 10),
      // Entries run 1..n without gaps (the checker fails otherwise), so the count is the head's seq.
      head: report.summary ? { seq: report.summary.entries } : null,
      summary: report.summary,
      runUrl: process.env.RUN_URL ?? null,
    },
    null,
    2,
  ) + "\n",
);
console.log(ok ? "LEDGER OK" : "LEDGER FAILED");
