// Writes release-manifest.json for one staged release folder: the lockstep version, the runtime identifier, the
// pinned runtime and the SHA-256 and size of every file (except the manifest itself).
// Usage: node scripts/write-release-manifest.mjs <folder> <version> <rid> <runtimeVersion>
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const [folder, version, rid, runtimeVersion] = process.argv.slice(2);
if (!folder || !version || !rid || !runtimeVersion) {
  console.error('usage: write-release-manifest.mjs <folder> <version> <rid> <runtimeVersion>');
  process.exit(2);
}

const files = [];
const walk = (dir) => {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full);
    else files.push(full);
  }
};
walk(folder);

const manifestName = 'release-manifest.json';
const entries = files
  .map((full) => path.relative(folder, full).split(path.sep).join('/'))
  .filter((rel) => rel !== manifestName)
  .sort()
  .map((rel) => {
    const bytes = readFileSync(path.join(folder, rel));
    return { path: rel, sha256: createHash('sha256').update(bytes).digest('hex'), size: statSync(path.join(folder, rel)).size };
  });

const manifest = {
  name: 'hagicode-mod-scanner',
  version,
  runtimeIdentifier: rid,
  runtimeFramework: { name: 'Microsoft.NETCore.App', version: runtimeVersion },
  files: entries,
};
writeFileSync(path.join(folder, manifestName), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
console.log(`wrote ${manifestName} with ${entries.length} files`);
