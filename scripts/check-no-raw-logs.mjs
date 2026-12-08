// Fails if application code logs except through src/log.ts.
// Message bodies must not be able to reach console.* by accident.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const src = fileURLToPath(new URL("../src/", import.meta.url));
const files = [];
const walk = (dir) => {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) walk(path);
    else if (path.endsWith(".ts")) files.push(path);
  }
};
walk(src);

const pattern = /console\.(log|error|warn|info|debug)\s*\(/;
const offenders = [];
for (const path of files) {
  if (path.endsWith(`${join("src", "log.ts")}`) || path.endsWith("/log.ts") || path.endsWith("\\log.ts")) continue;
  const text = readFileSync(path, "utf8");
  if (pattern.test(text)) offenders.push(path);
}
if (offenders.length) {
  console.error("console.* is only allowed in src/log.ts:");
  for (const path of offenders) console.error(`  ${path}`);
  process.exit(1);
}
