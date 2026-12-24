import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { resolveCapabilityPaths } from '../src/host/path-resolution.ts';

function tempRoot() {
  const root = mkdtempSync(path.join(os.tmpdir(), 'dsh-grants-path-'));
  return realpathSync.native(root);
}

function toPosix(value) {
  return value.replace(/\\/g, '/');
}

function capability(paths, overrides = {}) {
  return { tool: 'read', effect: 'read', paths, ...overrides };
}

function ok(capabilityValue, cwd) {
  const result = resolveCapabilityPaths(capabilityValue, cwd);
  assert.equal(result.ok, true, `expected resolved paths, got ${JSON.stringify(result)}`);
  return result;
}

function fail(capabilityValue, cwd) {
  const result = resolveCapabilityPaths(capabilityValue, cwd);
  assert.equal(result.ok, false, `expected fail closed, got ${JSON.stringify(result)}`);
  assert.equal(result.code, 'path_resolution_failed');
  assert.equal(typeof result.message, 'string');
  assert.ok(result.message.length > 0);
  return result;
}

function createFixture() {
  const root = tempRoot();
  const workspace = path.join(root, 'workspace');
  const outside = path.join(root, 'outside');
  mkdirSync(workspace, { recursive: true });
  mkdirSync(outside, { recursive: true });
  mkdirSync(path.join(workspace, 'inside-dir'), { recursive: true });
  mkdirSync(path.join(outside, 'out-dir'), { recursive: true });
  writeFileSync(path.join(workspace, 'inside-file.txt'), 'inside');
  writeFileSync(path.join(workspace, 'inside-dir', 'nested.txt'), 'nested');
  writeFileSync(path.join(outside, 'secret.txt'), 'secret');
  writeFileSync(path.join(outside, 'out-dir', 'outside.txt'), 'outside');
  return { root, workspace, outside };
}

function linkDirectory(target, link) {
  symlinkSync(target, link, process.platform === 'win32' ? 'junction' : 'dir');
  assert.equal(lstatSync(link).isSymbolicLink(), true, `directory link was not created: ${link}`);
}

function linkFile(target, link) {
  symlinkSync(target, link, 'file');
  assert.equal(lstatSync(link).isSymbolicLink(), true, `file link was not created: ${link}`);
}

function createFileLinkOrSkip(t, target, link) {
  try {
    linkFile(target, link);
  } catch (error) {
    if (process.platform === 'win32' && (error?.code === 'EPERM' || error?.code === 'EACCES')) {
      t.skip('file symlinks require Windows privileges; junction tests cover link resolution');
      return false;
    }
    throw error;
  }
  return true;
}

test('resolves existing files and directories inside cwd without changes', () => {
  const { root, workspace } = createFixture();
  try {
    const ws = toPosix(workspace);
    const cap = capability(['.', 'inside-dir', 'inside-file.txt']);
    const result = ok(cap, workspace);
    const realWs = toPosix(realpathSync.native(workspace));

    assert.equal(result.capability, cap);
    assert.equal(result.realCwd, realWs);
    assert.equal(result.differs, false);
    assert.deepEqual(result.realCapability, {
      tool: 'read',
      effect: 'read',
      paths: ['.', 'inside-dir', 'inside-file.txt'],
    });
    assert.deepEqual(result.paths, [
      {
        lexicalPath: '.',
        lexicalAbsolute: ws,
        realPath: '.',
        realAbsolute: realWs,
        changed: false,
        exists: true,
      },
      {
        lexicalPath: 'inside-dir',
        lexicalAbsolute: `${ws}/inside-dir`,
        realPath: 'inside-dir',
        realAbsolute: `${realWs}/inside-dir`,
        changed: false,
        exists: true,
      },
      {
        lexicalPath: 'inside-file.txt',
        lexicalAbsolute: `${ws}/inside-file.txt`,
        realPath: 'inside-file.txt',
        realAbsolute: `${realWs}/inside-file.txt`,
        changed: false,
        exists: true,
      },
    ]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('allows missing tails under an existing directory without reading files', () => {
  const { root, workspace } = createFixture();
  try {
    const ws = toPosix(workspace);
    const realWs = toPosix(realpathSync.native(workspace));
    const result = ok(capability(['new-dir/nested/new-file.txt', 'new-file.txt']), workspace);

    assert.equal(result.differs, false);
    assert.equal(result.paths.length, 2);
    assert.deepEqual(result.paths[0], {
      lexicalPath: 'new-dir/nested/new-file.txt',
      lexicalAbsolute: `${ws}/new-dir/nested/new-file.txt`,
      realPath: 'new-dir/nested/new-file.txt',
      realAbsolute: `${realWs}/new-dir/nested/new-file.txt`,
      changed: false,
      exists: false,
    });
    assert.deepEqual(result.paths[1], {
      lexicalPath: 'new-file.txt',
      lexicalAbsolute: `${ws}/new-file.txt`,
      realPath: 'new-file.txt',
      realAbsolute: `${realWs}/new-file.txt`,
      changed: false,
      exists: false,
    });
    assert.deepEqual(result.realCapability.paths, ['new-dir/nested/new-file.txt', 'new-file.txt']);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('resolves directory links inside and outside cwd, link chains and link ancestors', () => {
  const { root, workspace, outside } = createFixture();
  try {
    const linkIn = path.join(workspace, 'link-in-dir');
    const linkOut = path.join(workspace, 'link-out-dir');
    const linkChain = path.join(workspace, 'link-chain');
    const linkOutChain = path.join(workspace, 'link-out-chain');
    linkDirectory(path.join(workspace, 'inside-dir'), linkIn);
    linkDirectory(path.join(outside, 'out-dir'), linkOut);
    linkDirectory(linkIn, linkChain);
    linkDirectory(linkOut, linkOutChain);

    const realWs = toPosix(realpathSync.native(workspace));
    const realOutside = toPosix(realpathSync.native(outside));
    const result = ok(
      capability([
        'link-chain/nested.txt',
        'link-in-dir/nested.txt',
        'link-out-chain/outside.txt',
        'link-out-dir/outside.txt',
      ]),
      workspace,
    );
    const byLexical = new Map(result.paths.map(item => [item.lexicalPath, item]));

    assert.equal(result.differs, true);
    assert.deepEqual(byLexical.get('link-in-dir/nested.txt'), {
      lexicalPath: 'link-in-dir/nested.txt',
      lexicalAbsolute: `${toPosix(workspace)}/link-in-dir/nested.txt`,
      realPath: 'inside-dir/nested.txt',
      realAbsolute: `${realWs}/inside-dir/nested.txt`,
      changed: true,
      exists: true,
    });
    assert.deepEqual(byLexical.get('link-chain/nested.txt'), {
      lexicalPath: 'link-chain/nested.txt',
      lexicalAbsolute: `${toPosix(workspace)}/link-chain/nested.txt`,
      realPath: 'inside-dir/nested.txt',
      realAbsolute: `${realWs}/inside-dir/nested.txt`,
      changed: true,
      exists: true,
    });
    assert.deepEqual(byLexical.get('link-out-dir/outside.txt'), {
      lexicalPath: 'link-out-dir/outside.txt',
      lexicalAbsolute: `${toPosix(workspace)}/link-out-dir/outside.txt`,
      realPath: `${realOutside}/out-dir/outside.txt`,
      realAbsolute: `${realOutside}/out-dir/outside.txt`,
      changed: true,
      exists: true,
    });
    assert.deepEqual(byLexical.get('link-out-chain/outside.txt'), {
      lexicalPath: 'link-out-chain/outside.txt',
      lexicalAbsolute: `${toPosix(workspace)}/link-out-chain/outside.txt`,
      realPath: `${realOutside}/out-dir/outside.txt`,
      realAbsolute: `${realOutside}/out-dir/outside.txt`,
      changed: true,
      exists: true,
    });
    assert.deepEqual(result.realCapability.paths, [
      `${realOutside}/out-dir/outside.txt`,
      'inside-dir/nested.txt',
    ]);
    assert.equal(result.realCapability.tool, 'read');
    assert.equal(result.realCapability.effect, 'read');

    const absoluteLinkWithoutCwd = ok(capability([toPosix(linkIn)]), undefined);
    assert.equal(absoluteLinkWithoutCwd.realCwd, null);
    assert.deepEqual(absoluteLinkWithoutCwd.paths[0], {
      lexicalPath: toPosix(linkIn),
      lexicalAbsolute: toPosix(linkIn),
      realPath: `${realWs}/inside-dir`,
      realAbsolute: `${realWs}/inside-dir`,
      changed: true,
      exists: true,
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('resolves a symlinked cwd alias to realCwd and marks lexical changes', () => {
  const { root, workspace } = createFixture();
  try {
    const alias = path.join(root, 'workspace-alias');
    linkDirectory(workspace, alias);
    const realWs = toPosix(realpathSync.native(workspace));
    const result = ok(capability(['inside-file.txt']), alias);

    assert.equal(result.realCwd, realWs);
    assert.equal(result.differs, true);
    assert.deepEqual(result.paths[0], {
      lexicalPath: 'inside-file.txt',
      lexicalAbsolute: `${toPosix(alias)}/inside-file.txt`,
      realPath: 'inside-file.txt',
      realAbsolute: `${realWs}/inside-file.txt`,
      changed: true,
      exists: true,
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('resolves missing tails through symlink ancestors', () => {
  const { root, workspace, outside } = createFixture();
  try {
    linkDirectory(path.join(workspace, 'inside-dir'), path.join(workspace, 'link-in-dir'));
    linkDirectory(path.join(outside, 'out-dir'), path.join(workspace, 'link-out-dir'));
    const realWs = toPosix(realpathSync.native(workspace));
    const realOutside = toPosix(realpathSync.native(outside));

    const result = ok(
      capability(['link-in-dir/new-child.txt', 'link-out-dir/new-child.txt']),
      workspace,
    );
    assert.equal(result.differs, true);
    assert.deepEqual(result.paths[0], {
      lexicalPath: 'link-in-dir/new-child.txt',
      lexicalAbsolute: `${toPosix(workspace)}/link-in-dir/new-child.txt`,
      realPath: 'inside-dir/new-child.txt',
      realAbsolute: `${realWs}/inside-dir/new-child.txt`,
      changed: true,
      exists: false,
    });
    assert.deepEqual(result.paths[1], {
      lexicalPath: 'link-out-dir/new-child.txt',
      lexicalAbsolute: `${toPosix(workspace)}/link-out-dir/new-child.txt`,
      realPath: `${realOutside}/out-dir/new-child.txt`,
      realAbsolute: `${realOutside}/out-dir/new-child.txt`,
      changed: true,
      exists: false,
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('resolves direct file symlinks inside and outside cwd', (t) => {
  const { root, workspace, outside } = createFixture();
  try {
    const linkInside = path.join(workspace, 'link-inside.txt');
    const linkOutside = path.join(workspace, 'link-outside.txt');
    const linkChain = path.join(workspace, 'link-chain.txt');
    if (!createFileLinkOrSkip(t, path.join(workspace, 'inside-file.txt'), linkInside)) return;
    linkFile(path.join(outside, 'secret.txt'), linkOutside);
    linkFile(linkInside, linkChain);

    const realWs = toPosix(realpathSync.native(workspace));
    const realOutside = toPosix(realpathSync.native(outside));
    const result = ok(
      capability(['link-chain.txt', 'link-inside.txt', 'link-outside.txt']),
      workspace,
    );
    const byLexical = new Map(result.paths.map(item => [item.lexicalPath, item]));
    assert.equal(result.differs, true);
    assert.deepEqual(byLexical.get('link-inside.txt'), {
      lexicalPath: 'link-inside.txt',
      lexicalAbsolute: `${toPosix(workspace)}/link-inside.txt`,
      realPath: 'inside-file.txt',
      realAbsolute: `${realWs}/inside-file.txt`,
      changed: true,
      exists: true,
    });
    assert.deepEqual(byLexical.get('link-chain.txt'), {
      lexicalPath: 'link-chain.txt',
      lexicalAbsolute: `${toPosix(workspace)}/link-chain.txt`,
      realPath: 'inside-file.txt',
      realAbsolute: `${realWs}/inside-file.txt`,
      changed: true,
      exists: true,
    });
    assert.deepEqual(byLexical.get('link-outside.txt'), {
      lexicalPath: 'link-outside.txt',
      lexicalAbsolute: `${toPosix(workspace)}/link-outside.txt`,
      realPath: `${realOutside}/secret.txt`,
      realAbsolute: `${realOutside}/secret.txt`,
      changed: true,
      exists: true,
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('fails closed on broken links and never treats them as new files', () => {
  const { root, workspace } = createFixture();
  try {
    const brokenLink = path.join(workspace, 'broken');
    linkDirectory(path.join(root, 'missing-target'), brokenLink);

    const direct = fail(capability(['broken']), workspace);
    assert.equal(direct.pathIndex, 0);
    assert.match(direct.message, /realpath|resolve|ENOENT/i);

    const child = fail(capability(['inside-file.txt', 'broken/child.txt']), workspace);
    assert.equal(child.pathIndex, 1);
    assert.match(child.message, /realpath|resolve|ENOENT/i);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('fails closed on symlink loops', () => {
  const { root, workspace } = createFixture();
  try {
    const loopA = path.join(workspace, 'loop-a');
    const loopB = path.join(workspace, 'loop-b');
    linkDirectory(loopB, loopA);
    linkDirectory(loopA, loopB);

    const direct = fail(capability(['loop-a']), workspace);
    assert.equal(direct.pathIndex, 0);
    assert.match(direct.message, /realpath|resolve|ELOOP|loop/i);

    const child = fail(capability(['inside-file.txt', 'loop-a/child.txt']), workspace);
    assert.equal(child.pathIndex, 1);
    assert.match(child.message, /realpath|resolve|ELOOP|loop/i);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('requires cwd for relative paths while absolute paths work without cwd', () => {
  const { root, workspace, outside } = createFixture();
  try {
    const realWs = toPosix(realpathSync.native(workspace));
    const ws = toPosix(workspace);
    const outsideFile = path.join(outside, 'secret.txt');
    const outsideNormalized = toPosix(outsideFile);

    const missingCwd = fail(capability(['inside-file.txt']), undefined);
    assert.equal(missingCwd.pathIndex, 0);
    assert.match(missingCwd.message, /cwd|working directory/i);
    const emptyCwd = fail(capability(['inside-file.txt']), '');
    assert.equal(emptyCwd.pathIndex, 0);

    const absoluteWithoutCwd = ok(capability([outsideNormalized]), undefined);
    assert.equal(absoluteWithoutCwd.realCwd, null);
    assert.equal(absoluteWithoutCwd.differs, false);
    assert.deepEqual(absoluteWithoutCwd.paths[0], {
      lexicalPath: outsideNormalized,
      lexicalAbsolute: outsideNormalized,
      realPath: outsideNormalized,
      realAbsolute: outsideNormalized,
      changed: false,
      exists: true,
    });

    const absoluteInsideWithCwd = ok(
      capability([toPosix(path.join(workspace, 'inside-file.txt'))]),
      workspace,
    );
    assert.equal(absoluteInsideWithCwd.realCwd, realWs);
    assert.equal(absoluteInsideWithCwd.differs, true);
    assert.equal(absoluteInsideWithCwd.paths[0].lexicalPath, `${ws}/inside-file.txt`);
    assert.equal(absoluteInsideWithCwd.paths[0].realPath, 'inside-file.txt');
    assert.equal(absoluteInsideWithCwd.paths[0].changed, true);
    assert.deepEqual(absoluteInsideWithCwd.realCapability.paths, ['inside-file.txt']);

    const absoluteOutsideWithCwd = ok(capability([outsideNormalized]), workspace);
    assert.equal(absoluteOutsideWithCwd.realCwd, realWs);
    assert.equal(absoluteOutsideWithCwd.differs, false);
    assert.equal(absoluteOutsideWithCwd.paths[0].realPath, outsideNormalized);
    assert.equal(absoluteOutsideWithCwd.paths[0].changed, false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('normalizes mixed separators, dot segments and parent-relative paths lexically', () => {
  const { root, workspace, outside } = createFixture();
  try {
    const realWs = toPosix(realpathSync.native(workspace));
    const realOutside = toPosix(realpathSync.native(outside));

    const cwdWithDotSegments = path.join(workspace, 'inside-dir', '..');
    const normalizedCwd = ok(capability(['inside-file.txt']), cwdWithDotSegments);
    assert.equal(normalizedCwd.realCwd, realWs);
    assert.equal(normalizedCwd.paths[0].lexicalPath, 'inside-file.txt');
    assert.equal(normalizedCwd.paths[0].lexicalAbsolute, `${toPosix(workspace)}/inside-file.txt`);
    assert.equal(normalizedCwd.paths[0].realAbsolute, `${realWs}/inside-file.txt`);
    assert.equal(normalizedCwd.paths[0].changed, false);
    assert.equal(normalizedCwd.differs, false);

    const nested = ok(capability(['inside-dir\\nested.txt']), workspace);
    assert.equal(nested.paths[0].lexicalPath, 'inside-dir\\nested.txt');
    assert.equal(nested.paths[0].lexicalAbsolute, `${toPosix(workspace)}/inside-dir/nested.txt`);
    assert.equal(nested.paths[0].realPath, 'inside-dir/nested.txt');
    assert.equal(nested.paths[0].realAbsolute, `${realWs}/inside-dir/nested.txt`);
    assert.equal(nested.paths[0].changed, true);
    assert.equal(nested.paths[0].exists, true);

    const upAndBack = ok(capability(['inside-dir/../inside-file.txt']), workspace);
    assert.equal(upAndBack.paths[0].lexicalAbsolute, `${toPosix(workspace)}/inside-file.txt`);
    assert.equal(upAndBack.paths[0].realPath, 'inside-file.txt');
    assert.equal(upAndBack.paths[0].changed, true);

    const outsideRelative = ok(capability(['../outside/secret.txt']), workspace);
    const expectedOutside = `${realOutside}/secret.txt`;
    assert.equal(outsideRelative.paths[0].lexicalAbsolute, `${toPosix(root)}/outside/secret.txt`);
    assert.equal(outsideRelative.paths[0].realAbsolute, expectedOutside);
    assert.equal(outsideRelative.paths[0].realPath, expectedOutside);
    assert.equal(outsideRelative.paths[0].changed, true);
    assert.equal(outsideRelative.paths[0].exists, true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('Windows path containment is case-insensitive and resolves canonical case', (t) => {
  if (process.platform !== 'win32') {
    t.skip('Windows-specific case-insensitivity test');
    return;
  }
  const { root, workspace } = createFixture();
  try {
    const caseFile = path.join(workspace, 'CaseFile.TXT');
    writeFileSync(caseFile, 'case');
    const realWs = toPosix(realpathSync.native(workspace));
    const canonicalFile = `${realWs}/CaseFile.TXT`;

    const relative = ok(capability(['casefile.txt']), workspace);
    assert.equal(relative.paths[0].lexicalPath, 'casefile.txt');
    assert.equal(relative.paths[0].lexicalAbsolute, `${toPosix(workspace)}/casefile.txt`);
    assert.equal(relative.paths[0].realPath, 'CaseFile.TXT');
    assert.equal(relative.paths[0].realAbsolute, canonicalFile);
    assert.equal(relative.paths[0].changed, true);
    assert.equal(relative.paths[0].exists, true);
    assert.equal(relative.differs, true);
    assert.deepEqual(relative.realCapability.paths, ['CaseFile.TXT']);

    const lowerAbsolute = normalizeDrive(path.join(workspace, 'casefile.txt').toLowerCase());
    const absolute = ok(capability([lowerAbsolute]), workspace);
    assert.equal(absolute.paths[0].lexicalPath, lowerAbsolute);
    assert.equal(absolute.paths[0].realPath, 'CaseFile.TXT');
    assert.equal(absolute.paths[0].realAbsolute, canonicalFile);
    assert.equal(absolute.paths[0].changed, true);
    assert.equal(absolute.paths[0].exists, true);
    assert.equal(absolute.differs, true);

    const upperCwd = path.join(workspace, '..', path.basename(workspace).toUpperCase());
    const fromUpperCwd = ok(capability(['inside-file.txt']), upperCwd);
    assert.equal(fromUpperCwd.realCwd, realWs);
    assert.equal(fromUpperCwd.paths[0].realPath, 'inside-file.txt');
    assert.equal(fromUpperCwd.paths[0].realAbsolute, `${realWs}/inside-file.txt`);
    assert.equal(fromUpperCwd.paths[0].exists, true);
    assert.equal(fromUpperCwd.paths[0].changed, true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

function normalizeDrive(value) {
  const replaced = value.replace(/\\/g, '/');
  return /^[A-Za-z]:\//.test(replaced) ? `${replaced[0].toUpperCase()}${replaced.slice(1)}` : replaced;
}

test('preserves capability order, deduplicates real capabilities and reports changes', () => {
  const { root, workspace } = createFixture();
  try {
    linkDirectory(path.join(workspace, 'inside-dir'), path.join(workspace, 'link-a'));
    linkDirectory(path.join(workspace, 'inside-dir'), path.join(workspace, 'link-b'));
    const cap = capability(['link-b', 'link-a']);
    const result = ok(cap, workspace);

    assert.equal(result.capability, cap);
    assert.equal(result.differs, true);
    assert.deepEqual(result.paths.map(item => item.lexicalPath), ['link-b', 'link-a']);
    assert.ok(result.paths.every(item => item.realPath === 'inside-dir' && item.changed === true));
    assert.deepEqual(result.realCapability, {
      tool: 'read',
      effect: 'read',
      paths: ['inside-dir'],
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('handles pathless capabilities without filesystem resolution', () => {
  const cap = capability([]);
  const result = ok(cap, undefined);
  assert.equal(result.capability, cap);
  assert.deepEqual(result.paths, []);
  assert.equal(result.realCwd, null);
  assert.equal(result.differs, false);
  assert.deepEqual(result.realCapability, { tool: 'read', effect: 'read', paths: [] });
});

test('fails closed on overlong raw relative paths', () => {
  const { root, workspace } = createFixture();
  try {
    const overlong = `${'./'.repeat(1100)}inside-file.txt`;
    const result = fail(capability([overlong]), workspace);
    assert.equal(result.pathIndex, 0);
    assert.match(result.message, /exceeds|too long|length/i);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('rejects ambiguous Windows path roots and UNC paths', (t) => {
  if (process.platform !== 'win32') {
    t.skip('Windows ambiguous path forms are platform-specific');
    return;
  }
  const { root, workspace } = createFixture();
  try {
    for (const bad of ['C:inside-file.txt', '\\inside-file.txt', '/inside-file.txt']) {
      const result = fail(capability([bad]), workspace);
      assert.equal(result.pathIndex, 0);
    }
    const uncPath = fail(capability(['\\\\server\\share\\file.txt']), workspace);
    assert.equal(uncPath.pathIndex, 0);
    assert.match(uncPath.message, /UNC|unsupported/i);
    assert.equal(fail(capability(['inside-file.txt']), 'C:workspace').pathIndex, undefined);
    assert.equal(fail(capability(['inside-file.txt']), '\\\\server\\share').pathIndex, undefined);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('fails closed on unavailable cwd and filesystem errors', () => {
  const { root, workspace } = createFixture();
  try {
    const missingCwd = path.join(root, 'missing-cwd');
    const unavailable = fail(capability(['inside-file.txt']), missingCwd);
    assert.equal(unavailable.pathIndex, undefined);
    assert.match(unavailable.message, /working directory|realpath|resolve/i);

    const absoluteWithMissingCwd = fail(
      capability([toPosix(path.join(workspace, 'inside-file.txt'))]),
      missingCwd,
    );
    assert.equal(absoluteWithMissingCwd.pathIndex, undefined);
    assert.match(absoluteWithMissingCwd.message, /working directory|realpath|resolve/i);

    const relativeCwd = fail(capability(['inside-file.txt']), 'relative/workspace');
    assert.equal(relativeCwd.pathIndex, undefined);
    assert.match(relativeCwd.message, /absolute|working directory/i);

    const fileAsParent = fail(capability(['inside-file.txt/child.txt']), workspace);
    assert.equal(fileAsParent.pathIndex, 0);
    assert.match(fileAsParent.message, /parent|directory|inspect|resolve/i);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('fails closed on invalid capabilities and paths', () => {
  const { root, workspace } = createFixture();
  try {
    const cases = [
      [null, undefined],
      [{ tool: 'read', effect: 'read', paths: 'inside-file.txt' }, workspace],
      [{ tool: 'read', effect: 'read', paths: [5] }, workspace],
      [{ tool: 'read', effect: 'read', paths: [''] }, workspace],
      [{ tool: 'read', effect: 'read', paths: ['bad\u0000path'] }, workspace],
      [{ tool: 'read', effect: 'read', paths: [], extra: true }, workspace],
      [{ tool: 'bad tool name!', effect: 'read', paths: ['inside-file.txt'] }, workspace],
      [capability(['inside-file.txt']), 42],
    ];
    for (const [cap, cwd] of cases) {
      const result = fail(cap, cwd);
      assert.equal(result.code, 'path_resolution_failed');
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
