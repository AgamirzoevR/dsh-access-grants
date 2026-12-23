import { test } from 'node:test';
import assert from 'node:assert/strict';
import { identifyAgent, resolveChain, roleOf } from '../src/identity.ts';

function makeHeader(id, overrides = {}) {
  return {
    version: 4,
    id,
    createdAt: 0,
    isSeeded: false,
    ...overrides,
  };
}

function lookupFrom(headers) {
  const byId = new Map(headers.map(header => [header.id, header]));
  return id => {
    const header = byId.get(id);
    return header === undefined ? undefined : { id: header.id, header };
  };
}

test('roleOf classifies subagent by origin and everything else as main', () => {
  assert.equal(roleOf(makeHeader('main-1')), 'main');
  assert.equal(roleOf(makeHeader('side-1', { origin: 'side', parentSession: 'main-1' })), 'main');
  assert.equal(roleOf(makeHeader('rewind-1', { origin: 'rewind', parentSession: 'main-1' })), 'main');
  assert.equal(roleOf(makeHeader('child-1', { origin: 'subagent', parentSession: 'main-1' })), 'subagent');
  assert.equal(roleOf(makeHeader('', { origin: 'subagent' })), 'subagent');
  assert.equal(roleOf(makeHeader('')), 'unknown');
});

test('resolveChain follows parentSession through live ancestors', () => {
  const grandparent = makeHeader('root');
  const parent = makeHeader('parent', { origin: 'subagent', parentSession: 'root' });
  const child = makeHeader('child', { origin: 'subagent', parentSession: 'parent' });
  const lookup = lookupFrom([grandparent, parent, child]);

  assert.deepEqual(resolveChain(child, lookup), ['child', 'parent', 'root']);
  assert.deepEqual(resolveChain(parent, lookup), ['parent', 'root']);
  assert.deepEqual(resolveChain(grandparent, lookup), ['root']);
});

test('resolveChain keeps a parent id when the parent header is unavailable', () => {
  const child = makeHeader('child', { origin: 'subagent', parentSession: 'missing-parent' });

  assert.deepEqual(resolveChain(child, () => undefined), ['child', 'missing-parent']);
});

test('resolveChain stops on cycles including self-parenting', () => {
  const a = makeHeader('a', { origin: 'subagent', parentSession: 'b' });
  const b = makeHeader('b', { origin: 'subagent', parentSession: 'c' });
  const c = makeHeader('c', { origin: 'subagent', parentSession: 'b' });
  const lookup = lookupFrom([a, b, c]);

  assert.deepEqual(resolveChain(a, lookup), ['a', 'b', 'c']);

  const self = makeHeader('self', { origin: 'subagent', parentSession: 'self' });
  assert.deepEqual(resolveChain(self, lookupFrom([self])), ['self']);
});

test('resolveChain enforces the ancestor limit', () => {
  const headers = [];
  const count = 40;
  for (let index = 0; index < count; index += 1) {
    const parentSession = index + 1 < count ? `s${index + 1}` : undefined;
    headers.push(makeHeader(`s${index}`, {
      origin: 'subagent',
      ...(parentSession === undefined ? {} : { parentSession }),
    }));
  }
  const lookup = lookupFrom(headers);

  const defaultChain = resolveChain(headers[0], lookup);
  assert.equal(defaultChain.length, 33);
  assert.equal(defaultChain[0], 's0');
  assert.equal(defaultChain.at(-1), 's32');

  assert.deepEqual(resolveChain(headers[0], lookup, 2), ['s0', 's1', 's2']);
  assert.deepEqual(resolveChain(headers[0], lookup, 0), ['s0']);
});

test('identifyAgent returns serializable identity with full lineage', () => {
  const root = makeHeader('root');
  const child = makeHeader('child', {
    origin: 'subagent',
    parentSession: 'root',
    delegationDepth: 1,
    agentPreset: 'reviewer',
  });
  const lookup = lookupFrom([root, child]);

  assert.deepEqual(identifyAgent(child, lookup), {
    role: 'subagent',
    sessionId: 'child',
    origin: 'subagent',
    parentSession: 'root',
    delegationDepth: 1,
    agentPreset: 'reviewer',
    chain: ['child', 'root'],
  });

  const main = identifyAgent(root, lookup);
  assert.equal(main.role, 'main');
  assert.deepEqual(main, { role: 'main', sessionId: 'root', chain: ['root'] });
  assert.equal('origin' in main, false);
  assert.equal('parentSession' in main, false);
});
