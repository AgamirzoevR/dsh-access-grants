/**
 * Stage 2 integration driver (loaded only into a temporary DSH profile).
 *
 * Runs inside the real DSH 0.3.0-rc.4 composition and exercises the full
 * server contour: allow/deny/ask approval, grant TTL/uses/revocation,
 * subagent inheritance, session settings, owner-only Remote, audit, headless
 * fail-closed behavior, policy validation/save/reload, corrupt policy recovery,
 * workspace policy rejection and path resolution through a deterministic
 * workspace directory junction escaping outside or targeting a denied real
 * path. It writes JSON to STAGE2_REPORT.
 */

import { randomUUID } from 'node:crypto'
import { realpathSync } from 'node:fs'
import { lstat, mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import path from 'node:path'

export const name = 'stage2-driver'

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

function chooseLabel(question, choice) {
  const options = Array.isArray(question?.options) ? question.options : []
  if (options.length === 0) return null
  if (choice.kind === 'deny') {
    return options.find(option => option.label === 'Deny')?.label ?? null
  }
  if (choice.kind === 'once') {
    return options.find(option => option.label === 'Allow once')?.label ?? null
  }
  if (choice.kind === 'ttl') {
    return options.find(option => option.label.includes(choice.text))?.label ?? null
  }
  return null
}

export function apply(ctx) {
  const reportPath = process.env.STAGE2_REPORT
  if (!reportPath) return
  let answererEnabled = false
  let answerChoice = { kind: 'deny' }

  ctx.on('user-questions/request', async (request, next) => {
    if (!answererEnabled) return next()
    const agent = request.agent
    if (agent?.session?.header?.origin === 'subagent') return next()
    const question = request.questions?.[0]
    const label = chooseLabel(question, answerChoice)
    if (label === null) return next()
    return { answers: [{ id: question.id, selected: [label] }] }
  }, { global: true, prepend: true })

  const control = {
    enableAnswerer(enabled) { answererEnabled = enabled },
    choose(choice) { answerChoice = choice },
  }
  setTimeout(() => {
    run(ctx, reportPath, control).catch(async (error) => {
      await writeReport(reportPath, {
        ok: false,
        fatal: error instanceof Error ? (error.stack ?? error.message) : String(error),
        checks: [],
      }).catch(() => undefined)
    })
  }, 500)
}

async function run(ctx, reportPath, control) {
  const scenario = process.env.STAGE2_SCENARIO ?? 'main'
  const workspace = process.env.STAGE2_WORKSPACE ?? process.cwd()
  await mkdir(workspace, { recursive: true })
  await mkdir(path.join(workspace, 'src'), { recursive: true })
  await writeFile(path.join(workspace, 'src', 'app.ts'), 'export const value = 1;\n', 'utf8')
  await writeFile(path.join(workspace, '.env'), 'SECRET=1\n', 'utf8')

  const checks = []
  const bodyCalls = []
  const disposers = []
  let rootHandle
  let childHandle
  let forkHandle
  let extraHandle
  const extraHandles = []
  let nonOwnerPeer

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

  async function remote(method, args = {}, peer = ctx.connection.browserPeer) {
    return ctx.typertGateway.invoke({
      namespace: 'accessGrants',
      method,
      args,
      peer,
    })
  }

  async function remoteRequest(method, request, peer) {
    return remote(method, { request }, peer)
  }

  function registerTools() {
    const tools = [
      {
        name: 'ag_read',
        properties: { file_path: { type: 'string' } },
        required: ['file_path'],
      },
      {
        name: 'ag_edit',
        properties: { file_path: { type: 'string' } },
        required: ['file_path'],
      },
      {
        name: 'ag_exec',
        properties: { command: { type: 'string' } },
        required: ['command'],
      },
      {
        name: 'ag_echo',
        properties: {},
        required: [],
      },
    ]
    for (const tool of tools) {
      disposers.push(ctx.tools.register({
        name: tool.name,
        description: `Stage 2 test tool ${tool.name}.`,
        parameters: {
          type: 'object',
          properties: tool.properties,
          required: tool.required,
          additionalProperties: false,
        },
        output: {
          schema: { type: 'string' },
          render: (_args, value) => [{ type: 'text', text: String(value) }],
        },
        async execute() {
          bodyCalls.push(tool.name)
          return `executed:${tool.name}`
        },
      }))
    }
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
    registerTools()
    control.enableAnswerer(false)
    control.choose({ kind: 'deny' })

    if (scenario === 'main') {
      const rootId = `stage2-root-${randomUUID()}`
      rootHandle = await ctx.agents.create({ sessionId: rootId, meta: { cwd: workspace } })
      const rootAgent = rootHandle.agent

      await check('allow rule runs without approval and without grants', async () => {
        control.enableAnswerer(false)
        const before = bodyCalls.filter(name => name === 'ag_read').length
        const call = await callTool(rootAgent, 'ag_read', { file_path: 'src/app.ts' })
        expectSuccess(call, 'ag_read', 'allow read')
        assert(bodyCalls.filter(name => name === 'ag_read').length === before + 1, 'body must execute')
        const snap = await remoteRequest('snapshot', { sessionId: rootId })
        assert(Array.isArray(snap.grants) && snap.grants.length === 0, `expected no grants: ${JSON.stringify(snap.grants)}`)
        assert(snap.policy.ok === true && snap.policy.hash.startsWith('sha256:'), 'policy snapshot must be loaded')
        return { policyHash: snap.policy.hash }
      })

      await check('deny rule rejects call and cannot be overridden by a grant', async () => {
        const before = bodyCalls.filter(name => name === 'ag_read').length
        const denied = await callTool(rootAgent, 'ag_read', { file_path: '.env' })
        expectDenied(denied, 'ACCESS_GRANTS_DENIED', 'deny .env')
        assert(bodyCalls.filter(name => name === 'ag_read').length === before, 'denied tool body must not execute')
        const refused = await remoteRequest('issueGrant', {
          sessionId: rootId,
          ruleId: 'deny-secrets',
          ttl: '15m',
          capability: { tool: 'ag_read', effect: 'unknown', paths: ['.env'] },
        })
        assert(refused.ok === false, `issueGrant must reject deny rule: ${JSON.stringify(refused)}`)
        return refused
      })

      await check('ask deny option rejects and creates no grant', async () => {
        control.enableAnswerer(true)
        control.choose({ kind: 'deny' })
        const before = bodyCalls.filter(name => name === 'ag_edit').length
        const denied = await callTool(rootAgent, 'ag_edit', { file_path: 'src/app.ts' })
        expectDenied(denied, 'APPROVAL_DENIED', 'deny option')
        assert(bodyCalls.filter(name => name === 'ag_edit').length === before, 'denied body must not execute')
        const snap = await remoteRequest('snapshot', { sessionId: rootId })
        assert(snap.grants.length === 0, 'deny must not create a grant')
      })

      await check('ask one-time approval runs once and does not persist a grant', async () => {
        control.enableAnswerer(true)
        control.choose({ kind: 'once' })
        const before = bodyCalls.filter(name => name === 'ag_edit').length
        const allowed = await callTool(rootAgent, 'ag_edit', { file_path: 'src/app.ts' })
        expectSuccess(allowed, 'ag_edit', 'once')
        assert(bodyCalls.filter(name => name === 'ag_edit').length === before + 1, 'once body must execute')
        const snap = await remoteRequest('snapshot', { sessionId: rootId })
        assert(snap.grants.length === 0, 'one-time approval must not create a grant')
        // Next call asks again; deny it.
        control.choose({ kind: 'deny' })
        const denied = await callTool(rootAgent, 'ag_edit', { file_path: 'src/app.ts' })
        expectDenied(denied, 'APPROVAL_DENIED', 'once second call')
      })

      await check('ask TTL grant passes, reuses, consumes uses and stops at the limit', async () => {
        control.enableAnswerer(true)
        control.choose({ kind: 'ttl', text: '15 minutes' })
        const first = await callTool(rootAgent, 'ag_edit', { file_path: 'src/app.ts' })
        expectSuccess(first, 'ag_edit', 'ttl first')
        let snap = await remoteRequest('snapshot', { sessionId: rootId })
        const grant = snap.grants.find(item => item.ttl === '15m' && item.ruleId === 'ask-edit')
        assert(grant !== undefined, `expected 15m grant: ${JSON.stringify(snap.grants)}`)
        assert(grant.source === 'approval' && grant.maxUses === 2, 'grant bounds must match rule')
        assert(grant.status === 'active' && grant.remainingUses === 1, `expected active 1 remaining use: ${JSON.stringify(grant)}`)
        assert(grant.policyHash === snap.policy.hash, 'grant policyHash must match current policy')
        assert(Array.isArray(grant.capability.paths) && grant.capability.paths[0] === 'src/app.ts', 'capability snapshot must be normalized')

        control.enableAnswerer(false)
        const second = await callTool(rootAgent, 'ag_edit', { file_path: 'src/app.ts' })
        expectSuccess(second, 'ag_edit', 'ttl second')
        snap = await remoteRequest('snapshot', { sessionId: rootId })
        const exhausted = snap.grants.find(item => item.id === grant.id)
        assert(exhausted.remainingUses === 0 && exhausted.status === 'exhausted', `expected exhausted grant: ${JSON.stringify(exhausted)}`)

        const third = await callTool(rootAgent, 'ag_edit', { file_path: 'src/app.ts' }, 4000)
        expectDenied(third, 'APPROVAL_', 'ttl exhausted')
        return { grantId: grant.id }
      })

      await check('expired admin grant stops working by wall clock', async () => {
        control.enableAnswerer(false)
        const issued = await remoteRequest('issueGrant', {
          sessionId: rootId,
          ruleId: 'ask-edit',
          ttl: '200ms',
          maxUses: 2,
          capability: { tool: 'ag_edit', effect: 'unknown', paths: ['src/app.ts'] },
        })
        assert(issued.ok === true, `issueGrant failed: ${JSON.stringify(issued)}`)
        const before = bodyCalls.filter(name => name === 'ag_edit').length
        const allowed = await callTool(rootAgent, 'ag_edit', { file_path: 'src/app.ts' })
        expectSuccess(allowed, 'ag_edit', 'ttl 200ms first')
        assert(bodyCalls.filter(name => name === 'ag_edit').length === before + 1, 'grant call must execute')
        await new Promise(resolve => setTimeout(resolve, 320))
        const snap = await remoteRequest('snapshot', { sessionId: rootId })
        const expired = snap.grants.find(item => item.id === issued.grant.id)
        assert(expired.status === 'expired', `expected expired grant: ${JSON.stringify(expired)}`)
        control.enableAnswerer(true)
        control.choose({ kind: 'deny' })
        const denied = await callTool(rootAgent, 'ag_edit', { file_path: 'src/app.ts' })
        expectDenied(denied, 'APPROVAL_DENIED', 'expired grant')
        control.enableAnswerer(false)
        return { grantId: issued.grant.id }
      })

      await check('revoking one grant and revoking all grants take effect on the next call', async () => {
        const issued = await remoteRequest('issueGrant', {
          sessionId: rootId,
          ruleId: 'ask-edit',
          ttl: 'session',
          maxUses: 2,
          capability: { tool: 'ag_edit', effect: 'unknown', paths: ['src/app.ts'] },
        })
        assert(issued.ok === true, `issueGrant failed: ${JSON.stringify(issued)}`)
        control.enableAnswerer(false)
        const allowed = await callTool(rootAgent, 'ag_edit', { file_path: 'src/app.ts' })
        expectSuccess(allowed, 'ag_edit', 'before revoke')
        const revoked = await remoteRequest('revokeGrant', { sessionId: rootId, grantId: issued.grant.id, reason: 'test' })
        assert(revoked.ok === true && revoked.grant.revoked === true, `revoke failed: ${JSON.stringify(revoked)}`)
        control.enableAnswerer(true)
        control.choose({ kind: 'deny' })
        const denied = await callTool(rootAgent, 'ag_edit', { file_path: 'src/app.ts' })
        expectDenied(denied, 'APPROVAL_DENIED', 'after revoke')
        control.enableAnswerer(false)

        const one = await remoteRequest('issueGrant', {
          sessionId: rootId, ruleId: 'ask-edit', ttl: '15m',
          capability: { tool: 'ag_edit', effect: 'unknown', paths: ['src/app.ts'] },
        })
        const two = await remoteRequest('issueGrant', {
          sessionId: rootId, ruleId: 'ask-edit', ttl: 'session',
          capability: { tool: 'ag_edit', effect: 'unknown', paths: ['src/app.ts'] },
        })
        assert(one.ok === true && two.ok === true, 'issue grants for revokeAll failed')
        const all = await remoteRequest('revokeAll', { sessionId: rootId, reason: 'all' })
        assert(all.ok === true && all.grants.length >= 2, `revokeAll failed: ${JSON.stringify(all)}`)
        const snap = await remoteRequest('snapshot', { sessionId: rootId })
        assert(snap.grants.length > 0 && snap.grants.every(item => item.revoked === true), 'all grants must be revoked')
      })

      await check('session settings tighten read into ask and inherit to subagents', async () => {
        const set = await remoteRequest('setSessionSettings', { sessionId: rootId, settings: { profileId: 'strict' } })
        assert(set.ok === true && set.settings.profileId === 'strict', `set settings failed: ${JSON.stringify(set)}`)
        control.enableAnswerer(true)
        control.choose({ kind: 'deny' })
        const rootRead = await callTool(rootAgent, 'ag_read', { file_path: 'src/app.ts' })
        expectDenied(rootRead, 'APPROVAL_DENIED', 'tightened read')

        const childId = `stage2-child-settings-${randomUUID()}`
        const child = await ctx.agents.create({
          sessionId: childId,
          meta: { cwd: workspace, parentSession: rootId, origin: 'subagent', delegationDepth: 1 },
        })
        extraHandles.push(child)
        const childRead = await callTool(child.agent, 'ag_read', { file_path: 'src/app.ts' })
        expectDenied(childRead, 'DELEGATED_CALLER', 'tightened child read')

        const invalid = await remoteRequest('setSessionSettings', { sessionId: rootId, settings: { profileId: 'missing' } })
        assert(invalid.ok === false, 'invalid profile must fail')
        const unknownField = await remoteRequest('setSessionSettings', { sessionId: rootId, settings: { profileId: 'strict', extra: true } })
        assert(unknownField.ok === false, 'unknown settings field must fail')

        const cleared = await remoteRequest('setSessionSettings', { sessionId: rootId, settings: null })
        assert(cleared.ok === true && cleared.settings === null, 'clear settings failed')
        control.enableAnswerer(false)
        const allowed = await callTool(rootAgent, 'ag_read', { file_path: 'src/app.ts' })
        expectSuccess(allowed, 'ag_read', 'after clearing settings')
      })

      let inheritedGrantId
      await check('subagent inherits parent grant then loses it on revocation', async () => {
        const issued = await remoteRequest('issueGrant', {
          sessionId: rootId,
          ruleId: 'ask-edit',
          ttl: 'session',
          maxUses: 2,
          capability: { tool: 'ag_edit', effect: 'unknown', paths: ['src/app.ts'] },
        })
        assert(issued.ok === true, `issueGrant failed: ${JSON.stringify(issued)}`)
        inheritedGrantId = issued.grant.id
        const childId = `stage2-child-${randomUUID()}`
        childHandle = await ctx.agents.create({
          sessionId: childId,
          meta: { cwd: workspace, parentSession: rootId, origin: 'subagent', delegationDepth: 1 },
        })
        control.enableAnswerer(false)
        const before = bodyCalls.filter(name => name === 'ag_edit').length
        const allowed = await callTool(childHandle.agent, 'ag_edit', { file_path: 'src/app.ts' })
        expectSuccess(allowed, 'ag_edit', 'child inherited')
        assert(bodyCalls.filter(name => name === 'ag_edit').length === before + 1, 'child body must execute')
        const snap = await remoteRequest('snapshot', { sessionId: rootId })
        const grant = snap.grants.find(item => item.id === inheritedGrantId)
        assert(grant.usesUsed === 1, `expected shared use counter 1: ${JSON.stringify(grant)}`)

        const revoked = await remoteRequest('revokeGrant', { sessionId: rootId, grantId: inheritedGrantId, reason: 'child-check' })
        assert(revoked.ok === true, 'revoke parent grant failed')
        control.enableAnswerer(true)
        control.choose({ kind: 'deny' })
        const childDenied = await callTool(childHandle.agent, 'ag_edit', { file_path: 'src/app.ts' })
        expectDenied(childDenied, 'DELEGATED_CALLER', 'child after revoke')
        const childAsks = await callTool(childHandle.agent, 'ag_exec', { command: 'echo child' })
        expectDenied(childAsks, 'DELEGATED_CALLER', 'child ask')
        control.enableAnswerer(false)
      })

      await check('grant with subagents false is not inherited by a subagent', async () => {
        const issued = await remoteRequest('issueGrant', {
          sessionId: rootId,
          ruleId: 'ask-exec',
          ttl: '15m',
          maxUses: 1,
          capability: { tool: 'ag_exec', effect: 'unknown', paths: [] },
        })
        assert(issued.ok === true, `issueGrant failed: ${JSON.stringify(issued)}`)
        control.enableAnswerer(false)
        // The root grant is still unused; the child must not inherit it.
        const childExec = await callTool(childHandle.agent, 'ag_exec', { command: 'echo child' })
        expectDenied(childExec, 'DELEGATED_CALLER', 'child exec')
        const rootExec = await callTool(rootAgent, 'ag_exec', { command: 'echo root' })
        expectSuccess(rootExec, 'ag_exec', 'root exec')
        return { grantId: issued.grant.id }
      })

      await check('ordinary fork does not inherit parent grants', async () => {
        control.enableAnswerer(true)
        control.choose({ kind: 'deny' })
        const forkId = `stage2-fork-${randomUUID()}`
        forkHandle = await ctx.agents.create({
          sessionId: forkId,
          meta: { cwd: workspace, parentSession: rootId },
        })
        const denied = await callTool(forkHandle.agent, 'ag_edit', { file_path: 'src/app.ts' })
        expectDenied(denied, 'APPROVAL_DENIED', 'fork must ask')
        control.enableAnswerer(false)
      })

      await check('policy validation, save and manual reload work; invalid save preserves the old policy', async () => {
        const validText = await readFile(process.env.STAGE2_VALID_POLICY, 'utf8')
        const invalidValidation = await remoteRequest('validatePolicy', { text: '{broken' })
        assert(invalidValidation.ok === false && invalidValidation.error.code === 'policy.invalid_json', `unexpected validation: ${JSON.stringify(invalidValidation)}`)
        const validValidation = await remoteRequest('validatePolicy', { text: validText })
        assert(validValidation.ok === true && validValidation.hash.startsWith('sha256:'), `unexpected validation: ${JSON.stringify(validValidation)}`)
        const invalidSave = await remoteRequest('savePolicy', { text: '{broken' })
        assert(invalidSave.ok === false, 'invalid save must fail')
        control.enableAnswerer(false)
        const stillAllowed = await callTool(rootAgent, 'ag_read', { file_path: 'src/app.ts' })
        expectSuccess(stillAllowed, 'ag_read', 'old policy after invalid save')
        const extraField = await remoteRequest('savePolicy', { text: validText, path: 'C:/evil.json' })
        assert(extraField.ok === false && extraField.code === 'invalid_arguments', `unknown wire field must fail: ${JSON.stringify(extraField)}`)
        const saved = await remoteRequest('savePolicy', { text: validText })
        assert(saved.ok === true, `valid save failed: ${JSON.stringify(saved)}`)
        const reloaded = await remote('reloadPolicy')
        assert(reloaded.ok === true && reloaded.hash === saved.hash, `reload failed: ${JSON.stringify(reloaded)}`)
        const policySnapshot = await remote('getPolicy')
        assert(policySnapshot.ok === true && policySnapshot.hash === saved.hash, 'getPolicy mismatch')
      })

      await check('owner-only Remote denies non-owner peers', async () => {
        const ping = await remote('ping')
        assert(ping.ok === true && ping.plugin === 'dsh-access-grants', `ping failed: ${JSON.stringify(ping)}`)
        nonOwnerPeer = ctx.connection.createPeer({
          principal: { kind: 'stage2-non-owner' },
          interactions: 'none',
        })
        for (const [method, args] of [
          ['ping', {}],
          ['snapshot', { request: { sessionId: rootId } }],
          ['issueGrant', { request: { sessionId: rootId, ruleId: 'ask-edit', ttl: '15m', capability: { tool: 'ag_edit', effect: 'unknown', paths: ['src/app.ts'] } } }],
        ]) {
          let denied = false
          try {
            await remote(method, args, nonOwnerPeer)
          } catch (error) {
            const code = error && typeof error === 'object' ? error.code : null
            assert(typeof code === 'string' && code.includes('remote-access/denied'),
              `expected remote-access/denied for ${method}, got ${String(code)} ${String(error?.message ?? error)}`)
            denied = true
          }
          assert(denied, `non-owner ${method} must be denied`)
        }
      })

      await check('headless ask without answerer fails closed quickly', async () => {
        const noAnswerId = `stage2-noanswer-${randomUUID()}`
        extraHandle = await ctx.agents.create({ sessionId: noAnswerId, meta: { cwd: workspace } })
        extraHandles.push(extraHandle)
        control.enableAnswerer(false)
        const before = bodyCalls.filter(name => name === 'ag_edit').length
        const started = Date.now()
        const denied = await callTool(extraHandle.agent, 'ag_edit', { file_path: 'src/app.ts' }, 4000)
        const elapsed = Date.now() - started
        expectDenied(denied, 'APPROVAL_', 'headless ask')
        assert(bodyCalls.filter(name => name === 'ag_edit').length === before, 'headless denied body must not execute')
        assert(elapsed < 3000, `headless ask must fail closed without hanging (took ${elapsed}ms)`)
        return { elapsedMs: elapsed, content: denied.summary.content }
      })

      await check('audit log contains decision, grant, approval and policy events', async () => {
        const audit = await remoteRequest('audit', { limit: 500 })
        assert(audit.ok === true && Array.isArray(audit.entries), `audit failed: ${JSON.stringify(audit)}`)
        const types = new Set(audit.entries.map(entry => entry?.type))
        for (const required of ['policy_loaded', 'decision', 'approval', 'grant_issued', 'grant_used', 'grant_revoked']) {
          assert(types.has(required), `audit missing ${required}; types=${[...types].join(',')}`)
        }
        const invalidAudit = await remoteRequest('audit', { limit: 0 })
        assert(invalidAudit.ok === false, 'audit limit 0 must fail')
      })

      await check('prepare session grant and persisted session for restart/resume', async () => {
        control.enableAnswerer(false)
        const issued = await remoteRequest('issueGrant', {
          sessionId: rootId,
          ruleId: 'ask-edit',
          ttl: 'session',
          maxUses: 2,
          capability: { tool: 'ag_edit', effect: 'unknown', paths: ['src/app.ts'] },
        })
        assert(issued.ok === true, `resume grant issue failed: ${JSON.stringify(issued)}`)
        rootAgent.session.append('turn/start', { turn: 1 })
        await ctx.sessions.flush(rootAgent.session)
        rootAgent.session.append('turn/end', { turn: 1, reason: { kind: 'completed' } })
        await ctx.sessions.flush(rootAgent.session)
        return { grantId: issued.grant.id, sessionId: rootId }
      })

      const resumeDetail = checks.find(item => item.name === 'prepare session grant and persisted session for restart/resume')?.detail
      await writeReport(reportPath, {
        ok: checks.every(item => item.ok),
        scenario,
        checks,
        bodyCalls,
        resumeSessionId: resumeDetail?.sessionId ?? rootId,
        resumeGrantId: resumeDetail?.grantId ?? null,
      })
      return
    }

    if (scenario === 'resume') {
      const sessionId = process.env.STAGE2_RESUME_SESSION_ID
      assert(typeof sessionId === 'string' && sessionId.length > 0, 'STAGE2_RESUME_SESSION_ID is required')
      await check('resumed session keeps its active grant across DSH restart', async () => {
        control.enableAnswerer(false)
        rootHandle = await ctx.agents.resume({ resumeSessionId: sessionId })
        const agent = rootHandle.agent
        const snapBefore = await remoteRequest('snapshot', { sessionId })
        const before = snapBefore.grants.find(item => item.ruleId === 'ask-edit' && item.revoked === false)
        assert(before !== undefined, `expected persisted grant after restart: ${JSON.stringify(snapBefore.grants)}`)
        assert(before.ttl === 'session' && before.expiresAt === null, 'session grant must persist with null expiry')
        const allowed = await callTool(agent, 'ag_edit', { file_path: 'src/app.ts' })
        expectSuccess(allowed, 'ag_edit', 'resumed grant')
        const snapAfter = await remoteRequest('snapshot', { sessionId })
        const after = snapAfter.grants.find(item => item.id === before.id)
        assert(after.usesUsed === before.usesUsed + 1, `uses must persist and increment: ${JSON.stringify(after)}`)
        return { sessionId, grantId: before.id, usesBefore: before.usesUsed, usesAfter: after.usesUsed }
      })
      await writeReport(reportPath, {
        ok: checks.every(item => item.ok),
        scenario,
        checks,
        bodyCalls,
      })
      return
    }

    if (scenario === 'bad-policy') {
      const rootId = `stage2-badpolicy-${randomUUID()}`
      rootHandle = await ctx.agents.create({ sessionId: rootId, meta: { cwd: workspace } })
      const rootAgent = rootHandle.agent
      await check('corrupt initial policy fails closed and is reported in snapshot and audit', async () => {
        control.enableAnswerer(false)
        const denied = await callTool(rootAgent, 'ag_read', { file_path: 'src/app.ts' })
        expectDenied(denied, 'POLICY_UNAVAILABLE', 'bad policy deny')
        const snap = await remoteRequest('snapshot', { sessionId: rootId })
        assert(snap.policy.ok === false, 'policy must not be loaded')
        assert(snap.policy.error?.code === 'policy.invalid_json', `unexpected policy error: ${JSON.stringify(snap.policy.error)}`)
        assert(snap.errors.policy?.code === 'policy.invalid_json', 'snapshot errors must expose policy error')
        const audit = await remoteRequest('audit', { limit: 100 })
        assert(audit.ok === true && audit.entries.some(entry => entry.type === 'policy_error' && entry.code === 'policy.invalid_json'),
          `audit missing policy_error: ${JSON.stringify(audit)}`)
        return { policyError: snap.policy.error }
      })
      await check('owner savePolicy recovers a corrupt initial policy', async () => {
        const validText = await readFile(process.env.STAGE2_VALID_POLICY, 'utf8')
        const saved = await remoteRequest('savePolicy', { text: validText })
        assert(saved.ok === true, `savePolicy recovery failed: ${JSON.stringify(saved)}`)
        const snap = await remoteRequest('snapshot', { sessionId: rootId })
        assert(snap.policy.ok === true && snap.policy.error === null, `policy must recover: ${JSON.stringify(snap.policy)}`)
        const allowed = await callTool(rootAgent, 'ag_read', { file_path: 'src/app.ts' })
        expectSuccess(allowed, 'ag_read', 'after recovery')
        const audit = await remoteRequest('audit', { limit: 100 })
        assert(audit.ok === true && audit.entries.some(entry => entry.type === 'policy_loaded'), 'recovery must be audited')
      })
      await writeReport(reportPath, {
        ok: checks.every(item => item.ok),
        scenario,
        checks,
        bodyCalls,
      })
      return
    }

    if (scenario === 'workspace-policy') {
      const rootId = `stage2-workspace-policy-${randomUUID()}`
      rootHandle = await ctx.agents.create({ sessionId: rootId, meta: { cwd: workspace } })
      const rootAgent = rootHandle.agent
      await check('policy inside workspace is rejected fail-closed', async () => {
        control.enableAnswerer(false)
        const denied = await callTool(rootAgent, 'ag_read', { file_path: 'src/app.ts' })
        expectDenied(denied, 'POLICY_UNAVAILABLE', 'workspace policy deny')
        const snap = await remoteRequest('snapshot', { sessionId: rootId })
        assert(snap.policy.ok === false, 'policy must not load from workspace')
        assert(snap.policy.error?.code === 'policy.path_in_workspace', `unexpected policy error: ${JSON.stringify(snap.policy.error)}`)
        const validText = await readFile(process.env.STAGE2_VALID_POLICY, 'utf8')
        const saved = await remoteRequest('savePolicy', { text: validText })
        assert(saved.ok === false && saved.error?.code === 'policy.path_in_workspace', `save in workspace must be rejected: ${JSON.stringify(saved)}`)
        const audit = await remoteRequest('audit', { limit: 100 })
        assert(audit.ok === true && audit.entries.some(entry => entry.type === 'policy_error' && entry.code === 'policy.path_in_workspace'),
          `audit missing workspace policy error: ${JSON.stringify(audit)}`)
        return { policyError: snap.policy.error }
      })
      await writeReport(reportPath, {
        ok: checks.every(item => item.ok),
        scenario,
        checks,
        bodyCalls,
      })
      return
    }

    if (scenario === 'path-resolution') {
      const escapeLink = path.join(workspace, 'src', 'escape-link')
      let fixtureInfo
      try {
        fixtureInfo = await lstat(escapeLink)
      } catch (error) {
        throw new Error(`deterministic path-resolution fixture is missing at ${escapeLink}: ${error instanceof Error ? error.message : String(error)}`)
      }
      assert(fixtureInfo.isSymbolicLink(), `path-resolution fixture at ${escapeLink} must be a symlink/junction`)
      const realOutside = realpathSync.native(path.join(path.dirname(workspace), 'outside')).replaceAll('\\', '/')
      const rootId = `stage2-path-resolution-${randomUUID()}`
      rootHandle = await ctx.agents.create({ sessionId: rootId, meta: { cwd: workspace } })
      const rootAgent = rootHandle.agent

      async function findDecision(predicate) {
        const audit = await remoteRequest('audit', { limit: 200 })
        assert(audit.ok === true && Array.isArray(audit.entries), `audit failed: ${JSON.stringify(audit)}`)
        return [...audit.entries].reverse().find(predicate)
      }

      await check('ordinary workspace path call still succeeds', async () => {
        control.enableAnswerer(false)
        const before = bodyCalls.filter(name => name === 'ag_read').length
        const allowed = await callTool(rootAgent, 'ag_read', { file_path: 'src/app.ts' })
        expectSuccess(allowed, 'ag_read', 'ordinary workspace read')
        assert(bodyCalls.filter(name => name === 'ag_read').length === before + 1, 'ordinary read body must execute')
        const entry = await findDecision(item =>
          item?.type === 'decision'
          && item.tool === 'ag_read'
          && item.action === 'allow'
          && item.phase === 'pre-execute'
          && item.ruleId === 'allow-read')
        assert(entry !== undefined, 'audit missing allow-read decision')
      })

      await check('junction escaping the workspace is denied by real-path evaluation', async () => {
        control.enableAnswerer(false)
        const before = bodyCalls.filter(name => name === 'ag_read').length
        const denied = await callTool(rootAgent, 'ag_read', { file_path: 'src/escape-link/outside.txt' })
        expectDenied(denied, 'ACCESS_GRANTS_DENIED', 'junction escape')
        assert(bodyCalls.filter(name => name === 'ag_read').length === before, 'denied escape body must not execute')
        const entry = await findDecision(item =>
          item?.type === 'decision'
          && item.tool === 'ag_read'
          && item.action === 'deny'
          && item.phase === 'pre-execute'
          && typeof item.explanation === 'string'
          && item.explanation.includes('Resolved real paths:'))
        assert(entry !== undefined, 'audit missing deny explanation with resolved path')
        const expectedNote = `Resolved real paths: src/escape-link/outside.txt -> ${realOutside}/outside.txt`
        assert(entry.explanation.includes(expectedNote), `explanation must map lexical path to real outside path: ${entry.explanation}`)
        return { explanation: entry.explanation }
      })

      await check('junction to an explicitly denied real path is denied by the real-path rule', async () => {
        control.enableAnswerer(false)
        const before = bodyCalls.filter(name => name === 'ag_read').length
        const denied = await callTool(rootAgent, 'ag_read', { file_path: 'src/escape-link/protected.txt' })
        expectDenied(denied, 'ACCESS_GRANTS_DENIED', 'junction denied real path')
        assert(denied.summary.content.includes('deny-protected'), `expected deny-protected rule in denial: ${denied.summary.content}`)
        assert(bodyCalls.filter(name => name === 'ag_read').length === before, 'denied protected body must not execute')
        const entry = await findDecision(item =>
          item?.type === 'decision'
          && item.tool === 'ag_read'
          && item.action === 'deny'
          && item.phase === 'pre-execute'
          && item.ruleId === 'deny-protected')
        assert(entry !== undefined, 'audit missing deny-protected decision')
        assert(entry.source === 'rule', `deny-protected source must be rule: ${JSON.stringify(entry)}`)
        const expectedNote = `Resolved real paths: src/escape-link/protected.txt -> ${realOutside}/protected.txt`
        assert(typeof entry.explanation === 'string' && entry.explanation.includes(expectedNote), `deny explanation must map lexical path to denied real path: ${entry.explanation}`)
        return { explanation: entry.explanation }
      })

      await writeReport(reportPath, {
        ok: checks.every(item => item.ok),
        scenario,
        checks,
        bodyCalls,
      })
      return
    }

    await writeReport(reportPath, {
      ok: false,
      fatal: `Unknown STAGE2_SCENARIO "${scenario}"`,
      checks,
    })
  } finally {
    try { await nonOwnerPeer?.dispose?.() } catch {}
    for (const handle of extraHandles.reverse()) {
      try { await handle?.dispose?.() } catch {}
    }
    try { await forkHandle?.dispose?.() } catch {}
    try { await childHandle?.dispose?.() } catch {}
    try { await rootHandle?.dispose?.() } catch {}
    for (const dispose of disposers.reverse()) {
      try { dispose() } catch {}
    }
  }
}
