import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { createRemoteContribution, REMOTE_METHODS } from '../src/client/remote.ts';

const projectRoot = path.resolve(import.meta.dirname, '..');

async function hostRemoteMethods() {
  const source = await readFile(path.join(projectRoot, 'src', 'host', 'remote.ts'), 'utf8');
  const methods = [];
  const pattern = /@Remote\s*\r?\n\s*([A-Za-z_$][\w$]*)\s*\(([^)]*)\)/g;
  for (const match of source.matchAll(pattern)) {
    const name = match[1];
    const params = match[2].split(',').map(value => value.trim()).filter(Boolean);
    const wireNames = params.map((value) => {
      const nameMatch = /^([A-Za-z_$][\w$]*)/.exec(value);
      assert.notEqual(nameMatch, null, `unexpected host Remote parameter "${value}"`);
      return nameMatch[1];
    });
    methods.push({ name, wireNames });
  }
  return methods;
}

test('client Remote descriptors cover every host accessGrants method and wire field', async () => {
  const host = await hostRemoteMethods();
  assert.ok(host.length >= 11, `expected at least 11 host methods, got ${host.length}`);
  const contribution = createRemoteContribution();
  assert.equal(contribution.package, 'dsh-access-grants');
  const descriptors = contribution.descriptors;
  assert.equal(descriptors.length, host.length);
  assert.equal(descriptors.length, REMOTE_METHODS.length);

  for (const method of host) {
    const descriptor = descriptors.find(item => item.method === method.name);
    assert.notEqual(descriptor, undefined, `missing descriptor for ${method.name}`);
    assert.equal(descriptor.service, 'accessGrants');
    assert.equal(descriptor.namespace, 'accessGrants');
    assert.equal(descriptor.id, `dsh-access-grants#accessGrants/${method.name}`);
    assert.deepEqual(descriptor.invocation, { kind: 'direct' });
    assert.equal(descriptor.mode, undefined);
    assert.equal(descriptor.result.mode, 'strict');
    assert.equal(typeof descriptor.result.create, 'function');
    assert.equal(descriptor.parameters.length, method.wireNames.length, `wire arity mismatch for ${method.name}`);
    for (const [index, wireName] of method.wireNames.entries()) {
      const parameter = descriptor.parameters[index];
      assert.equal(parameter.name, wireName, `parameter name mismatch for ${method.name}`);
      assert.equal(parameter.wire, wireName, `wire name mismatch for ${method.name}`);
      assert.equal(parameter.source, 'json');
      assert.equal(parameter.codec.mode, 'strict');
      assert.equal(typeof parameter.codec.create, 'function');
    }
  }
});

test('client Remote descriptors preserve exact request wire field', async () => {
  const descriptors = createRemoteContribution().descriptors;
  const noArgs = new Set(['ping', 'getPolicy', 'reloadPolicy']);
  const requestMethods = new Set([
    'snapshot',
    'validatePolicy',
    'savePolicy',
    'issueGrant',
    'revokeGrant',
    'revokeAll',
    'setSessionSettings',
    'audit',
  ]);
  for (const descriptor of descriptors) {
    if (noArgs.has(descriptor.method)) {
      assert.deepEqual(descriptor.parameters, [], `${descriptor.method} must take no arguments`);
    } else if (requestMethods.has(descriptor.method)) {
      assert.equal(descriptor.parameters.length, 1, `${descriptor.method} must take request`);
      assert.equal(descriptor.parameters[0].wire, 'request');
      assert.equal(descriptor.parameters[0].codec.mode, 'strict');
    } else {
      assert.fail(`unexpected host method in descriptors: ${descriptor.method}`);
    }
  }
});

test('client Remote descriptors are fresh clones and expose expected method list', () => {
  const first = createRemoteContribution();
  const second = createRemoteContribution();
  assert.notEqual(first, second);
  assert.notEqual(first.descriptors[0], second.descriptors[0]);
  const names = new Set(first.descriptors.map(item => item.method));
  assert.deepEqual([...names].sort(), [
    'audit',
    'getPolicy',
    'issueGrant',
    'ping',
    'reloadPolicy',
    'revokeAll',
    'revokeGrant',
    'savePolicy',
    'setSessionSettings',
    'snapshot',
    'validatePolicy',
  ]);
});
