/**
 * Install-path verification driver (loaded only via a --patch overlay).
 *
 * Confirms that the bundle-installed access-grants plugin is active with its
 * default configuration (tenantId "personal", policy under
 * <DSH_HOME>/access-grants/policy.json, state under
 * <DSH_HOME>/permission-grants/personal), starts fail-closed without a policy
 * file, and lets the owner save a first policy through the owner-only Remote.
 */

import { randomUUID } from 'node:crypto'
import { existsSync, lstatSync, readFileSync } from 'node:fs'
import { mkdir, rename, writeFile } from 'node:fs/promises'
import path from 'node:path'

export const name = 'install-driver'

export const inject = [
  'tools',
  'agents',
  'sessions',
  'userQuestions',
  'typertGateway',
  'connection',
]

function textOf(result) {
  const blocks = Array.isArray(result?.content) ? result.content : []
  return blocks
    .filter(block => block && block.type === 'text' && typeof block.text === 'string')
    .map(block => block.text)
    .join('\n')
}

function summarizeResult(result) {
  return {
    isError: result?.isError ?? null,
    content: textOf(result),
    info: result?.info ?? null,
    error: result?.error === undefined ? null : {
      message: result.error?.message ?? null,
      code: result.error?.code ?? null,
      info: result.error?.info ?? null,
    },
  }
}

async function writeReport(reportPath, report) {
  const temp = `${reportPath}.${String(process.pid)}.tmp`
  await writeFile(temp, JSON.stringify(report, null, 2), 'utf8')
  await rename(temp, reportPath)
}

export function apply(ctx) {
  const reportPath = process.env.INSTALL_DRIVER_REPORT
  const workspace = process.env.INSTALL_DRIVER_WORKSPACE
  const home = process.env.INSTALL_DRIVER_HOME
  if (!reportPath || !workspace || !home) return
  setTimeout(() => {
    run(ctx, reportPath, workspace, home).catch(async (error) => {
      await writeReport(reportPath, {
        ok: false,
        fatal: error instanceof Error ? (error.stack ?? error.message) : String(error),
        checks: [],
      }).catch(() => undefined)
    })
  }, 500)
}

async function run(ctx, reportPath, workspace, home) {
  await mkdir(path.join(workspace, 'src'), { recursive: true })
  await writeFile(path.join(workspace, 'src', 'app.ts'), 'export const value = 1;\n', 'utf8')
  await writeFile(path.join(workspace, '.env'), 'SECRET=1\n', 'utf8')

  const checks = []
  const bodyCalls = []
  const disposers = []
  let rootHandle

  function assert(condition, message) {
    if (!condition) throw new Error(message)
  }

  async function check(checkName, fn) {
    try {
      const detail = await fn()
      checks.push({ name: checkName, ok: true, detail: detail ?? null })
    } catch (error) {
      checks.push({
        name: checkName,
        ok: false,
        error: error instanceof Error ? (error.stack ?? error.message) : String(error),
      })
    }
  }

  async function remote(method, args = {}) {
    return ctx.typertGateway.invoke({
      namespace: 'accessGrants',
      method,
      args,
      peer: ctx.connection.browserPeer,
    })
  }

  async function callTool(agent, toolName, args = {}, timeoutMs = 4000) {
    const callId = `call-${randomUUID()}`
    const batch = await ctx.tools.execute({
      calls: [{ type: 'tool-call', id: callId, name: toolName, arguments: JSON.stringify(args) }],
      signal: AbortSignal.timeout(timeoutMs),
      agent,
    })
    const entry = batch.results[0]
    assert(entry !== undefined, `no result for ${toolName}`)
    return { result: entry.result, summary: summarizeResult(entry.result), callId }
  }

  function expectDenied(call, code, label) {
    assert(call.result.isError === true, `${label}: expected error result, got ${JSON.stringify(call.summary)}`)
    assert(call.summary.content.includes(code), `${label}: expected ${code} in ${call.summary.content}`)
  }

  function expectSuccess(call, toolName, label) {
    assert(call.result.isError === false, `${label}: expected success, got ${JSON.stringify(call.summary)}`)
    assert(call.summary.content.includes(`executed:${toolName}`), `${label}: unexpected content ${call.summary.content}`)
  }

  try {
    disposers.push(ctx.tools.register({
      name: 'ag_read',
      description: 'Install verification read tool.',
      parameters: {
        type: 'object',
        properties: { file_path: { type: 'string' } },
        required: ['file_path'],
        additionalProperties: false,
      },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: String(value) }],
      },
      async execute() {
        bodyCalls.push('ag_read')
        return 'executed:ag_read'
      },
    }))

    const expectedPolicyPath = path.join(home, 'access-grants', 'policy.json')
    const expectedPolicyDir = path.join(home, 'access-grants')
    const expectedDataDir = path.join(home, 'permission-grants', 'personal')

    await check('bundle plugin is active and owner Remote ping succeeds', async () => {
      const ping = await remote('ping')
      assert(ping?.ok === true && ping.plugin === 'dsh-access-grants', `ping failed: ${JSON.stringify(ping)}`)
      return ping
    })

    await check('default config resolves tenantId personal and fail-closed missing policy', async () => {
      const snap = await remote('snapshot', { request: {} })
      assert(snap?.plugin === 'dsh-access-grants', `unexpected plugin: ${JSON.stringify(snap)}`)
      assert(snap.tenantId === 'personal', `expected default tenantId personal, got ${JSON.stringify(snap.tenantId)}`)
      assert(snap.locale === 'en', `expected default locale en, got ${JSON.stringify(snap.locale)}`)
      assert(snap.policy?.ok === false && snap.policy?.policy === null, 'missing policy must leave policy=null')
      assert(snap.policy?.error?.code === 'policy.read_failed', `unexpected policy error: ${JSON.stringify(snap.policy?.error)}`)
      assert(snap.errors?.storage === null, `storage must be healthy: ${JSON.stringify(snap.errors?.storage)}`)
      assert(snap.errors?.audit === null, `audit must be healthy: ${JSON.stringify(snap.errors?.audit)}`)
      return { tenantId: snap.tenantId, policyError: snap.policy.error.code }
    })

    await check('default parent directory exists, no policy is auto-created, state stays outside workspace', async () => {
      assert(existsSync(expectedPolicyDir), `expected policy directory ${expectedPolicyDir}`)
      const dirInfo = lstatSync(expectedPolicyDir)
      assert(dirInfo.isDirectory() && !dirInfo.isSymbolicLink(), 'policy directory must be a real directory')
      assert(!existsSync(expectedPolicyPath), 'no policy file may be created implicitly')
      assert(existsSync(expectedDataDir), `expected data directory ${expectedDataDir}`)
      const auditPath = path.join(expectedDataDir, 'audit.jsonl')
      assert(existsSync(auditPath), `expected audit log ${auditPath}`)
      const auditLines = readFileSync(auditPath, 'utf8').trim().split('\n').filter(Boolean).map(line => JSON.parse(line))
      assert(auditLines.some(entry => entry.type === 'policy_error' && entry.code === 'policy.read_failed'), 'initial policy error must be audited')
      for (const target of [expectedPolicyDir, expectedPolicyPath, expectedDataDir]) {
        const relative = path.relative(workspace, target)
        assert(relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative), `${target} must be outside workspace ${workspace}`)
      }
      return { policyPath: expectedPolicyPath, dataDir: expectedDataDir }
    })

    const rootId = `install-root-${randomUUID()}`
    rootHandle = await ctx.agents.create({ sessionId: rootId, meta: { cwd: workspace } })
    const rootAgent = rootHandle.agent

    await check('missing policy fails closed for tool calls', async () => {
      const denied = await callTool(rootAgent, 'ag_read', { file_path: 'src/app.ts' })
      expectDenied(denied, 'POLICY_UNAVAILABLE', 'first-run deny')
      assert(bodyCalls.length === 0, 'denied tool body must not execute')
      return denied.summary.content
    })

    const policy = {
      version: 1,
      tenantId: 'personal',
      defaultAction: 'deny',
      rules: [
        { id: 'allow-read', match: { tools: ['ag_read'], paths: ['src/**'] }, action: 'allow' },
        { id: 'deny-secrets', match: { paths: ['**/.env'] }, action: 'deny' },
      ],
      sessionProfiles: [],
    }

    await check('owner saves the first policy through Remote and it takes effect', async () => {
      const saved = await remote('savePolicy', { request: { text: `${JSON.stringify(policy, null, 2)}\n` } })
      assert(saved?.ok === true && typeof saved.hash === 'string' && saved.hash.startsWith('sha256:'), `save failed: ${JSON.stringify(saved)}`)
      assert(existsSync(expectedPolicyPath), 'saved policy file must exist at default path')
      const snap = await remote('snapshot', { request: { sessionId: rootId } })
      assert(snap.policy?.ok === true && snap.policy?.policy?.tenantId === 'personal', `policy not active: ${JSON.stringify(snap.policy)}`)
      assert(snap.policy.error === null, `policy error must clear after save: ${JSON.stringify(snap.policy.error)}`)
      const read = await callTool(rootAgent, 'ag_read', { file_path: 'src/app.ts' })
      expectSuccess(read, 'ag_read', 'allow read')
      assert(bodyCalls.length === 1, 'allowed tool body must execute once')
      const denied = await callTool(rootAgent, 'ag_read', { file_path: '.env' })
      expectDenied(denied, 'ACCESS_GRANTS_DENIED', 'deny .env')
      assert(bodyCalls.length === 1, 'denied call must not execute')
      return { hash: saved.hash }
    })

    await check('owner audit shows policy save and decisions', async () => {
      const audit = await remote('audit', { request: { limit: 100 } })
      assert(audit?.ok === true && Array.isArray(audit.entries), `audit failed: ${JSON.stringify(audit)}`)
      assert(audit.entries.some(entry => entry.type === 'policy_loaded' && entry.source === 'save'), 'audit missing policy_loaded save')
      assert(audit.entries.some(entry => entry.type === 'decision' && entry.action === 'deny' && entry.ruleId === 'deny-secrets'), 'audit missing deny decision')
      return { entries: audit.entries.length }
    })
  } finally {
    for (const dispose of disposers.reverse()) {
      try { dispose() } catch { /* ignore */ }
    }
    if (rootHandle !== undefined) {
      try { await rootHandle.dispose() } catch { /* ignore */ }
    }
  }

  await writeReport(reportPath, {
    ok: checks.length > 0 && checks.every(item => item.ok),
    checks,
  })
}
