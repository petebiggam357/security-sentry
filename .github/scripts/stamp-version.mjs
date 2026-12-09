#!/usr/bin/env node
// On a v* tag build, set the app version from the tag so installers and
// SENTRY_VERSION match the release. Local and branch builds leave the
// committed versions alone. The workflow only runs this for tag refs.

import { readFileSync, writeFileSync } from "node:fs";

const ref = process.env.GITHUB_REF || "";
const refName = process.env.GITHUB_REF_NAME || "";

if (!ref.startsWith("refs/tags/v")) {
  console.log(`Not a v* tag ref (${ref || "unset"}); leaving versions unchanged.`);
  process.exit(0);
}

const version = refName.startsWith("v") ? refName.slice(1) : refName;
// Cargo and Tauri accept semver with a pre-release or build suffix.
if (!/^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$/.test(version)) {
  console.error(`Refusing to stamp version from tag '${refName}'.`);
  process.exit(1);
}

function writeJson(path) {
  const json = JSON.parse(readFileSync(path, "utf8"));
  const previous = json.version;
  json.version = version;
  writeFileSync(path, `${JSON.stringify(json, null, 2)}\n`);
  console.log(`${path}: ${previous} -> ${version}`);
}

function writeCargoVersion(path) {
  const text = readFileSync(path, "utf8");
  const match = text.match(/^version = "([^"]*)"\r?$/m);
  if (!match) {
    console.error(`No package version in ${path}`);
    process.exit(1);
  }
  const updated = text.replace(/^version = "[^"]*"\r?$/m, `version = "${version}"`);
  writeFileSync(path, updated);
  console.log(`${path}: ${match[1]} -> ${version}`);
}

function writeLockPackage(path, packageName) {
  const text = readFileSync(path, "utf8");
  const pattern = new RegExp(`(name = "${packageName}"\\r?\\nversion = ")[^"]+(")`);
  if (!pattern.test(text)) {
    console.error(`No ${packageName} package version in ${path}`);
    process.exit(1);
  }
  const previous = text.match(pattern)[0].match(/version = "([^"]+)"/)[1];
  const updated = text.replace(pattern, `$1${version}$2`);
  writeFileSync(path, updated);
  console.log(`${path} (${packageName}): ${previous} -> ${version}`);
}

writeJson("src-tauri/tauri.conf.json");
writeJson("package.json");
writeCargoVersion("src-tauri/Cargo.toml");
writeCargoVersion("crates/sentry-core/Cargo.toml");
writeLockPackage("crates/sentry-core/Cargo.lock", "sentry-core");
console.log(`Stamped version ${version} from ${refName}.`);
