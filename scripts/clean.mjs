#!/usr/bin/env node
import { rm } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const projectRoot = path.resolve(import.meta.dirname, '..');

/**
 * Remove the build output directory (`lib`).
 * @param {string} [root] Project root directory.
 */
export async function cleanLib(root = projectRoot) {
  await rm(path.join(path.resolve(root), 'lib'), { recursive: true, force: true });
}

function isMain() {
  if (!process.argv[1]) return false;
  const entry = path.resolve(process.argv[1]);
  const self = fileURLToPath(import.meta.url);
  return process.platform === 'win32'
    ? entry.toLowerCase() === self.toLowerCase()
    : entry === self;
}

if (isMain()) {
  await cleanLib();
  console.log('clean: removed lib');
}
