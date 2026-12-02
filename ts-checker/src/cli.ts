#!/usr/bin/env node
// CLI: read a P8 vector bundle (file path or "-" for stdin) and print the decision in the vector's
// `airlock.expect` format as JSON. Several paths -> one JSON object per line, {"file", "result"}.
//   airlock-ts-check vector.json
//   airlock-ts-check --check vector.json   (also compares with the vector's own expect; exit 1 on mismatch)
import { readFileSync } from "node:fs";
import { runVector } from "./bundle.js";
import { compareExpect, expectOf } from "./compare.js";
import { JsonObject } from "./json.js";

function main(argv: string[]): number {
  let check = false;
  const files: string[] = [];
  for (const a of argv) {
    if (a === "--check") check = true;
    else if (a === "-h" || a === "--help") {
      process.stdout.write("usage: airlock-ts-check [--check] <vector.json|-> [...]\n");
      return 0;
    } else files.push(a);
  }
  if (files.length === 0) files.push("-");
  let bad = 0;
  for (const f of files) {
    const text = f === "-" ? readFileSync(0, "utf8") : readFileSync(f, "utf8");
    const vec = JSON.parse(text) as JsonObject;
    let result;
    try {
      result = runVector(vec);
    } catch (e) {
      result = { error: String((e as Error).message ?? e) };
      bad++;
    }
    let diffs: string[] | undefined;
    if (check && !("error" in result)) {
      const exp = expectOf(vec);
      diffs = exp ? compareExpect(exp, result) : [];
      if (diffs.length) bad++;
    }
    if (files.length === 1 && !check) process.stdout.write(JSON.stringify(result) + "\n");
    else process.stdout.write(JSON.stringify({ file: f, result, ...(diffs ? { pass: diffs.length === 0, diffs } : {}) }) + "\n");
  }
  return bad ? 1 : 0;
}

process.exitCode = main(process.argv.slice(2));
