// Run every vector under a directory and report the pass count per group.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { runVector } from "./bundle.js";
import { compareExpect, expectOf } from "./compare.js";
import { JsonObject } from "./json.js";

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const n of readdirSync(dir).sort()) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else if (n.endsWith(".json")) out.push(p);
  }
  return out;
}

const root = process.argv[2] ?? "../spec/skills/airlock-spec/vectors";
const groups = new Map<string, { pass: number; total: number }>();
const failures: string[] = [];
for (const f of walk(root)) {
  const rel = relative(root, f);
  const group = rel.split("/")[0];
  const g = groups.get(group) ?? { pass: 0, total: 0 };
  groups.set(group, g);
  const vec = JSON.parse(readFileSync(f, "utf8")) as JsonObject;
  const exp = expectOf(vec);
  if (!exp) continue;
  g.total++;
  let diffs: string[];
  try {
    diffs = compareExpect(exp, runVector(vec));
  } catch (e) {
    diffs = [`exception: ${(e as Error).stack ?? e}`];
  }
  if (diffs.length === 0) g.pass++;
  else failures.push(`FAIL ${rel}\n    ${diffs.join("\n    ")}`);
}
let pass = 0;
let total = 0;
for (const [name, g] of groups) {
  console.log(`${name.padEnd(10)} ${g.pass}/${g.total}`);
  pass += g.pass;
  total += g.total;
}
console.log(`TOTAL      ${pass}/${total}`);
for (const f of failures) console.log(f);
process.exitCode = pass === total ? 0 : 1;
