import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compileGlob, matchesGlob, normalizePath } from '../src/core/index.ts';

test('normalizePath canonicalizes relative paths', () => {
  const cases = [
    ['src/app.ts', 'src/app.ts'],
    ['./src//app.ts/', 'src/app.ts'],
    ['src\\ui\\App.tsx', 'src/ui/App.tsx'],
    ['src/feature/../app.ts', 'src/app.ts'],
    ['src/./app.ts', 'src/app.ts'],
    ['.', '.'],
    ['./', '.'],
    ['src/..', '.'],
    ['src/..hidden', 'src/..hidden'],
    ['..hidden', '..hidden'],
  ];
  for (const [input, expected] of cases) {
    const result = normalizePath(input);
    assert.equal(result.ok, true, `${input}: ${result.message}`);
    assert.equal(result.path, expected, input);
  }
});

test('normalizePath canonicalizes absolute and drive paths', () => {
  const cases = [
    ['/etc/passwd', '/etc/passwd'],
    ['/a/../b//', '/b'],
    ['/', '/'],
    ['C:\\Users\\Dev\\file.txt', 'C:/Users/Dev/file.txt'],
    ['c:/x/../y', 'C:/y'],
    ['C:\\', 'C:/'],
  ];
  for (const [input, expected] of cases) {
    const result = normalizePath(input);
    assert.equal(result.ok, true, `${input}: ${result.message}`);
    assert.equal(result.path, expected, input);
  }
});

test('normalizePath rejects invalid and escaping paths', () => {
  const cases = [
    [null, 'path.not_string'],
    [42, 'path.not_string'],
    ['', 'path.empty'],
    ['../secret', 'path.parent_escape'],
    ['a/../../secret', 'path.parent_escape'],
    ['/../secret', 'path.parent_escape'],
    ['C:/../secret', 'path.parent_escape'],
    ['src/\u0000/x', 'path.invalid_char'],
    ['src/\n/x', 'path.invalid_char'],
    ['src/\u007f/x', 'path.invalid_char'],
    ['a'.repeat(1025), 'path.too_long'],
    [Array.from({ length: 130 }, () => 'a').join('/'), 'path.too_long'],
  ];
  for (const [input, code] of cases) {
    const result = normalizePath(input);
    assert.equal(result.ok, false, String(input));
    assert.equal(result.code, code, String(input));
  }
});

test('normalizePath accepts boundary lengths and segment counts', () => {
  const maxPath = normalizePath('a'.repeat(1024));
  assert.equal(maxPath.ok, true);
  assert.equal(maxPath.path.length, 1024);

  const maxSegments = normalizePath(Array.from({ length: 128 }, () => 'a').join('/'));
  assert.equal(maxSegments.ok, true);

  const tooManySegments = normalizePath(Array.from({ length: 129 }, () => 'a').join('/'));
  assert.equal(tooManySegments.ok, false);
  assert.equal(tooManySegments.code, 'path.too_long');
});

test('compileGlob supports exact, *, ? and ** segments', () => {
  const table = [
    ['src/app.ts', 'src/app.ts', true],
    ['src/app.ts', 'src/other.ts', false],
    ['src/*', 'src/app.ts', true],
    ['src/*', 'src/a/b.ts', false],
    ['src/*', 'src', false],
    ['src/**', 'src', true],
    ['src/**', 'src/app.ts', true],
    ['src/**', 'src/a/b.ts', true],
    ['src/**', 'srcx/a.ts', false],
    ['src/**', 'docs/src/a.ts', false],
    ['**/.env', '.env', true],
    ['**/.env', 'repo/.env', true],
    ['**/.env', 'a/b/.env', true],
    ['**/.env', 'a/env', false],
    ['**/*.key', 'server.key', true],
    ['**/*.key', 'keys/server.key', true],
    ['**/*.key', '/etc/ssl/server.key', true],
    ['*.key', 'server.key', true],
    ['*.key', 'keys/server.key', false],
    ['src/**/test/*.ts', 'src/test/a.ts', true],
    ['src/**/test/*.ts', 'src/x/test/a.ts', true],
    ['src/**/test/*.ts', 'src/x/y/test/a.ts', true],
    ['src/**/test/*.ts', 'src/x/test/a.js', false],
    ['src/**/test/*.ts', 'src/test/sub/a.ts', false],
    ['a/**/b', 'a/b', true],
    ['a/**/b', 'a/x/b', true],
    ['file?.txt', 'file1.txt', true],
    ['file?.txt', 'file.txt', false],
    ['file?.txt', 'file12.txt', false],
    ['a?b', 'a/b', false],
    ['SRC/**', 'src/a.ts', false],
    ['src/[a].ts', 'src/[a].ts', true],
    ['src/[a].ts', 'src/a.ts', false],
    ['src/файл.ts', 'src/файл.ts', true],
    ['src/*.ts', 'src/файл.ts', true],
  ];
  for (const [pattern, path, expected] of table) {
    assert.equal(matchesGlob(pattern, path), expected, `${pattern} vs ${path}`);
  }
});

test('relative patterns also match absolute paths, absolute patterns require the same root', () => {
  assert.equal(matchesGlob('**/.env', '/repo/.env'), true);
  assert.equal(matchesGlob('**/.env', 'C:/repo/.env'), true);
  assert.equal(matchesGlob('src/**', '/repo/src/a.ts'), false);
  assert.equal(matchesGlob('**/src/**', '/repo/src/a.ts'), true);

  assert.equal(matchesGlob('/etc/**', '/etc/passwd'), true);
  assert.equal(matchesGlob('/etc/**', '/etc'), true);
  assert.equal(matchesGlob('/etc/**', 'etc/passwd'), false);
  assert.equal(matchesGlob('/etc/**', '/var/etc/passwd'), false);

  assert.equal(matchesGlob('c:/Users/**', 'C:/Users/Dev/a.ts'), true);
  assert.equal(matchesGlob('c:/Users/**', 'C:/Users'), true);
  assert.equal(matchesGlob('C:/Users/**', 'D:/Users/Dev/a.ts'), false);
  assert.equal(matchesGlob('C:/Users/**', '/Users/Dev/a.ts'), false);
  assert.equal(matchesGlob('C:/**', 'C:/x'), true);
  assert.equal(matchesGlob('/**', '/a/b'), true);
  assert.equal(matchesGlob('/**', 'a/b'), false);
  assert.equal(matchesGlob('/', '/'), true);
  assert.equal(matchesGlob('/', '/a'), false);
});

test('glob matching normalizes both sides and fails closed on invalid input', () => {
  assert.equal(matchesGlob('src/**', './src\\feature\\../app.ts'), true);
  assert.equal(matchesGlob('**/.env', 'src/../.env'), true);
  assert.equal(matchesGlob('**/.env', '../.env'), false);
  assert.equal(matchesGlob('src/**', ''), false);
  assert.equal(matchesGlob('***', 'a'), false);
});

test('compileGlob exposes normalized source and rejects invalid patterns', () => {
  const ok = compileGlob('./src//**');
  assert.equal(ok.ok, true);
  assert.equal(ok.source, 'src/**');
  assert.equal(ok.glob.matches('src/a.ts'), true);

  const cases = [
    [null, 'pattern.not_string'],
    ['', 'pattern.empty'],
    ['.', 'pattern.empty'],
    ['./', 'pattern.empty'],
    ['../**', 'pattern.parent_segment'],
    ['src/../**', 'pattern.parent_segment'],
    ['***', 'pattern.invalid_wildcard'],
    ['a**b', 'pattern.invalid_wildcard'],
    ['src/**.ts', 'pattern.invalid_wildcard'],
    ['src/\u0000.ts', 'pattern.invalid_char'],
    ['src/\n.ts', 'pattern.invalid_char'],
    ['a'.repeat(513), 'pattern.too_long'],
    [`${'./'.repeat(256)}src/**`, 'pattern.too_long'],
  ];
  for (const [pattern, code] of cases) {
    const result = compileGlob(pattern);
    assert.equal(result.ok, false, String(pattern));
    assert.equal(result.code, code, String(pattern));
  }
  assert.equal(matchesGlob(`${'./'.repeat(256)}src/**`, 'src/a.ts'), false);
});

function makeLcg(seed) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

test('glob parser and matcher survive deterministic fuzzing without throwing', () => {
  const random = makeLcg(0xc0ffee);
  const alphabet = 'abcXYZ012/.*?-_\\[]';
  let compiled = 0;
  for (let iteration = 0; iteration < 400; iteration += 1) {
    const patternLength = 1 + Math.floor(random() * 40);
    let pattern = '';
    for (let index = 0; index < patternLength; index += 1) {
      pattern += alphabet[Math.floor(random() * alphabet.length)];
    }
    const result = compileGlob(pattern);
    if (!result.ok) continue;
    compiled += 1;
    for (let attempt = 0; attempt < 20; attempt += 1) {
      const pathLength = Math.floor(random() * 40);
      let candidate = '';
      for (let index = 0; index < pathLength; index += 1) {
        candidate += alphabet[Math.floor(random() * alphabet.length)];
      }
      assert.equal(typeof result.glob.matches(candidate), 'boolean');
    }
  }
  assert.ok(compiled > 50, `expected some valid patterns, got ${compiled}`);
});

test('glob matcher is linear enough on adversarial inputs', () => {
  const started = performance.now();
  const patterns = [
    `${'a*'.repeat(170)}b`,
    `${'**/'.repeat(120)}*.ts`,
    `${'?' + '*'.repeat(1)}`.repeat(100),
  ];
  const longPath = 'a'.repeat(1024);
  const deepPath = Array.from({ length: 60 }, () => 'dir').join('/');
  for (const pattern of patterns) {
    const result = compileGlob(pattern);
    assert.equal(result.ok, true, `${pattern.slice(0, 20)}...`);
    for (let index = 0; index < 30; index += 1) {
      result.glob.matches(longPath);
      result.glob.matches(`${deepPath}/file${index}.ts`);
      result.glob.matches(`/abs/${deepPath}/file${index}.ts`);
    }
  }
  const elapsed = performance.now() - started;
  assert.ok(elapsed < 2000, `matcher took ${elapsed.toFixed(1)}ms`);
});
