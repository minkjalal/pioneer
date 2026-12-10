'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const rootDir = path.resolve(__dirname, '..');
const targetDirs = ['services', 'public', 'scripts', 'test'];
const files = [];

function walk(dir) {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full);
    else if (entry.isFile() && entry.name.endsWith('.js')) files.push(full);
  }
}

for (const d of targetDirs) walk(path.join(rootDir, d));

for (const f of files) {
  execFileSync(process.execPath, ['--check', f], { stdio: 'inherit' });
}

console.log(`[syntax-check] Verified ${files.length} JavaScript files with zero syntax errors.`);
