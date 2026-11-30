#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// `iya-pep` is an optional peer dependency, pinned to a git commit. npm installs
// a GitHub commit as a tarball and runs its `prepare`, which builds `dist`; a
// plain `npm ci` (CI, and a developer's checkout) needs nothing more. The demo
// image installs with `--ignore-scripts`, which skips `prepare`, so there the
// installed package has no `dist` and `import('iya-pep')` cannot load it.
// This builds the commit the lockfile resolved and copies `dist` into
// `node_modules/iya-pep`. It does not vendor the engine into this repository.

import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const installed = join(root, 'node_modules', 'iya-pep');
const marker = join(installed, 'dist', 'index.js');

if (existsSync(marker)) process.exit(0);
if (!existsSync(installed)) {
  console.error('node_modules/iya-pep is not installed; run npm install before npm test');
  process.exit(1);
}

const lock = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8'));
const resolved = lock.packages?.['node_modules/iya-pep']?.resolved ?? '';
const sha = /#([0-9a-f]{40})$/.exec(resolved)?.[1];
if (!sha) {
  console.error('package-lock.json does not resolve iya-pep to a git commit');
  process.exit(1);
}

const dir = mkdtempSync(join(tmpdir(), 'iya-pep-build-'));
try {
  const tarball = join(dir, 'iya-pep.tgz');
  const response = await fetch(`https://codeload.github.com/rcbj/iya-pep-nodejs/tar.gz/${sha}`);
  if (!response.ok) {
    console.error(`could not download iya-pep ${sha}: HTTP ${response.status}`);
    process.exit(1);
  }
  writeFileSync(tarball, Buffer.from(await response.arrayBuffer()));
  execFileSync('tar', ['-xzf', tarball, '-C', dir], { stdio: 'inherit' });
  const extracted = readdirSync(dir).find((name) => name !== 'iya-pep.tgz');
  if (!extracted) {
    console.error(`the iya-pep tarball for ${sha} was empty`);
    process.exit(1);
  }
  const source = join(dir, extracted);
  execFileSync('npm', ['ci'], { cwd: source, stdio: 'inherit' });
  execFileSync('npm', ['run', 'build'], { cwd: source, stdio: 'inherit' });
  const built = join(source, 'dist', 'index.js');
  if (!existsSync(built)) {
    console.error(`iya-pep ${sha} built no dist/index.js`);
    process.exit(1);
  }
  cpSync(join(source, 'dist'), join(installed, 'dist'), { recursive: true });
} finally {
  rmSync(dir, { recursive: true, force: true });
}
