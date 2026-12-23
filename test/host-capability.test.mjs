import { test } from 'node:test';
import assert from 'node:assert/strict';
import { extractCapability } from '../src/host/capability.ts';

const cwd = 'C:/repo';

function ok(call) {
  const result = extractCapability(call);
  assert.equal(result.ok, true, `expected capability, got ${JSON.stringify(result)}`);
  return result.capability;
}

function fail(call) {
  const result = extractCapability(call);
  assert.equal(result.ok, false, `expected failure, got ${JSON.stringify(result)}`);
  return result;
}

test('extractCapability maps filesystem read tools and canonicalizes workspace paths', () => {
  assert.deepEqual(ok({ name: 'read', arguments: { file_path: './src/app.ts' }, cwd }), {
    tool: 'read',
    effect: 'read',
    paths: ['src/app.ts'],
  });
  assert.deepEqual(ok({ name: 'read_image', arguments: { file_path: 'C:\\repo\\assets\\logo.png' }, cwd }), {
    tool: 'read_image',
    effect: 'read',
    paths: ['assets/logo.png'],
  });
  assert.deepEqual(ok({ name: 'read', arguments: { file_path: '/etc/passwd' }, cwd }), {
    tool: 'read',
    effect: 'read',
    paths: ['/etc/passwd'],
  });
  assert.deepEqual(ok({ name: 'read', arguments: { file_path: '../outside/secret.txt' }, cwd: 'C:/repo/sub' }), {
    tool: 'read',
    effect: 'read',
    paths: ['C:/repo/outside/secret.txt'],
  });
});

test('extractCapability maps write/edit/apply_patch and multi-path patches', () => {
  assert.deepEqual(ok({ name: 'write', arguments: { file_path: 'src/new.ts', content: 'x' }, cwd }), {
    tool: 'write',
    effect: 'write',
    paths: ['src/new.ts'],
  });
  assert.deepEqual(ok({ name: 'edit', arguments: { file_path: 'src/a.ts', old_string: 'a', new_string: 'b' }, cwd }), {
    tool: 'edit',
    effect: 'write',
    paths: ['src/a.ts'],
  });
  const patch = [
    '*** Begin Patch',
    '*** Add File: src/a.ts',
    '+hello',
    '*** Update File: src/b.ts',
    '*** Move to: src/c.ts',
    '@@',
    '-old',
    '+new',
    '*** Delete File: src/d.ts',
    '*** End Patch',
  ].join('\n');
  assert.deepEqual(ok({ name: 'apply_patch', arguments: { input: patch }, cwd }), {
    tool: 'apply_patch',
    effect: 'write',
    paths: ['src/a.ts', 'src/b.ts', 'src/c.ts', 'src/d.ts'],
  });
});

test('extractCapability maps glob/grep/bash and opaque tools without command parsing', () => {
  assert.deepEqual(ok({ name: 'glob', arguments: { pattern: '**/*.ts', path: 'src' }, cwd }), {
    tool: 'glob',
    effect: 'read',
    paths: ['src'],
  });
  assert.deepEqual(ok({ name: 'grep', arguments: { pattern: 'x' }, cwd }), {
    tool: 'grep',
    effect: 'read',
    paths: ['.'],
  });
  assert.deepEqual(ok({ name: 'bash', arguments: { command: 'rm -rf /', workdir: '/tmp' }, cwd }), {
    tool: 'bash',
    effect: 'execute',
    paths: [],
  });
  assert.deepEqual(ok({ name: 'web_search', arguments: { query: 'x' }, cwd }), {
    tool: 'web_search',
    effect: 'network',
    paths: [],
  });
});

test('extractCapability marks unknown tools as unknown and extracts common path arguments fail-closed', () => {
  assert.deepEqual(ok({ name: 'mcp.write', arguments: { file_path: 'src/x.ts' }, cwd }), {
    tool: 'mcp.write',
    effect: 'unknown',
    paths: ['src/x.ts'],
  });
  assert.deepEqual(ok({ name: 'mcp.echo', arguments: { text: 'hi' }, cwd }), {
    tool: 'mcp.echo',
    effect: 'unknown',
    paths: [],
  });
  const bad = fail({ name: 'mcp.write', arguments: { file_path: '../..' }, cwd });
  assert.equal(bad.code, 'tool_arguments_invalid');
});

test('extractCapability fails closed on malformed arguments and invalid paths', () => {
  assert.equal(fail({ name: 'read', arguments: {} , cwd }).code, 'tool_arguments_invalid');
  assert.equal(fail({ name: 'read', arguments: { file_path: '' }, cwd }).code, 'tool_arguments_invalid');
  assert.equal(fail({ name: 'read', arguments: { file_path: 'bad\u0000path' }, cwd }).code, 'tool_arguments_invalid');
  assert.equal(fail({ name: 'edit', arguments: null, cwd }).code, 'tool_arguments_invalid');
  assert.equal(fail({ name: 'apply_patch', arguments: { input: 5 }, cwd }).code, 'tool_arguments_invalid');
  assert.equal(fail({ name: 'glob', arguments: { pattern: 'x', path: 5 }, cwd }).code, 'tool_arguments_invalid');
  assert.equal(fail({ name: 'bad tool name!', arguments: {}, cwd }).code, 'capability_invalid');
});
