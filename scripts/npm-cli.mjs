#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';

/** Locate npm's JavaScript CLI without spawning through a shell. */
export function resolveNpmCli() {
  const candidates = [];
  if (typeof process.env.npm_execpath === 'string') candidates.push(process.env.npm_execpath);
  const nodeDir = path.dirname(process.execPath);
  candidates.push(path.join(nodeDir, 'node_modules', 'npm', 'bin', 'npm-cli.js'));
  candidates.push(path.join(nodeDir, 'npm', 'bin', 'npm-cli.js'));
  for (const candidate of candidates) {
    if (typeof candidate === 'string' && /\.[cm]?js$/i.test(candidate) && existsSync(candidate)) return candidate;
  }
  return null;
}

/** Run npm synchronously with a bounded, quiet error log level. */
export function runNpmSync(args, cwd) {
  const env = { ...process.env, npm_config_loglevel: 'error' };
  const cli = resolveNpmCli();
  if (cli !== null) {
    return spawnSync(process.execPath, [cli, ...args], {
      cwd,
      env,
      encoding: 'utf8',
      windowsHide: true,
    });
  }
  return spawnSync(process.platform === 'win32' ? 'npm.cmd' : 'npm', args, {
    cwd,
    env,
    encoding: 'utf8',
    windowsHide: true,
  });
}

/** Parse `npm pack --json` output, tolerating unrelated notice lines around JSON. */
export function parsePackJson(stdout) {
  const trimmed = stdout.trim();
  try {
    return JSON.parse(trimmed);
  } catch {
    const start = trimmed.indexOf('[');
    const end = trimmed.lastIndexOf(']');
    if (start >= 0 && end > start) return JSON.parse(trimmed.slice(start, end + 1));
    throw new Error('npm pack --json did not return JSON');
  }
}
