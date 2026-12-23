/**
 * Stage 0 integration driver (loaded only into a temporary DSH profile).
 *
 * It runs inside the real DSH 0.3.0-rc.4 composition, creates real live
 * agents, executes test tools through `ctx.tools.execute`, exercises
 * `tools/pre-execute`, `tools.guard`, `ctx.userQuestions.ask`, and invokes the
 * owner-only Remote service through `ctx.typertGateway`. The result is written
 * as JSON to `STAGE0_REPORT` for `scripts/verify-dsh.mjs`.
 */

import { randomUUID } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'

export const name = 'stage0-driver'

export const inject = [
  'tools',
  'agents',
  'sessions',
  'userQuestions',
  'typertGateway',
  'connection',
  'approval',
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
    error: result?.error === undefined ? null : { message: result.error?.message ?? null, code: result.error?.code ?? null },
  }
}

async function writeReport(reportPath, report) {
  await writeFile(reportPath, JSON.stringify(report, null, 2), 'utf8')
}

export function apply(ctx) {
  const reportPath = process.env.STAGE0_REPORT
  if (!reportPath) return
  let rootAgentRef
  // Answer only for the root agent. The listeners must be prepended ahead of
  // dsh-api-remotes' Remote event forwarder, which otherwise parks a
  // waterfall waiting for a connected browser client in this headless check.
  ctx.on('user-questions/request', async (request, next) => {
    if (request.agent === rootAgentRef && request.questions.length === 1) {
      return { answers: [{ id: request.questions[0].id, selected: ['Allow'] }] }
    }
    return next()
  }, { global: true, prepend: true })
  ctx.on('approval/request', async (request, next) => {
    if (request.agent === rootAgentRef && request.toolName === 'stage0_ask') return 'allowed-once'
    return next()
  }, { global: true, prepend: true })
  setTimeout(() => {
    run(ctx, reportPath, (agent) => { rootAgentRef = agent }).catch(async (error) => {
      await writeReport(reportPath, {
        ok: false,
        fatal: error instanceof Error ? (error.stack ?? error.message) : String(error),
        checks: [],
      }).catch(() => undefined)
    })
  }, 250)
}

async function run(ctx, reportPath, setRootAgent) {
  const workspace = process.env.STAGE0_WORKSPACE ?? process.cwd()
  await mkdir(workspace, { recursive: true })
  const checks = []
  const bodyCalls = []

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

  function assert(condition, message) {
    if (!condition) throw new Error(message)
  }

  const toolNames = [
    'stage0_deny',
    'stage0_delegate',
    'stage0_allow',
    'stage0_ask',
    'stage0_user_question',
    'stage0_guard_after_approval',
  ]

  const disposers = []
  let rootHandle
  let childHandle
  let nonOwnerPeer

  try {
    for (const toolName of toolNames) {
      disposers.push(ctx.tools.register({
        name: toolName,
        description: `Stage 0 fake tool ${toolName}.`,
        parameters: { type: 'object', properties: {}, additionalProperties: false },
        output: {
          schema: { type: 'string' },
          render: (_args, value) => [{ type: 'text', text: String(value) }],
        },
        async execute() {
          bodyCalls.push(toolName)
          return `executed:${toolName}`
        },
      }))
    }

    const rootId = `session-stage0-root-${randomUUID()}`
    rootHandle = await ctx.agents.create({
      sessionId: rootId,
      meta: { cwd: workspace },
    })

    const childId = `session-stage0-child-${randomUUID()}`
    childHandle = await ctx.agents.create({
      sessionId: childId,
      meta: {
        cwd: workspace,
        parentSession: rootId,
        origin: 'subagent',
        delegationDepth: 1,
      },
    })

    const rootAgent = rootHandle.agent
    const childAgent = childHandle.agent
    setRootAgent(rootAgent)

    async function callTool(agent, toolName, signal = AbortSignal.timeout(5000)) {
      const callId = `call-${randomUUID()}`
      const batch = await ctx.tools.execute({
        calls: [{ type: 'tool-call', id: callId, name: toolName, arguments: '{}' }],
        signal,
        agent,
      })
      const entry = batch.results[0]
      assert(entry !== undefined, `no result for ${toolName}`)
      return { result: entry.result, summary: summarizeResult(entry.result), callId }
    }

    await check('pre-execute deny', async () => {
      const { result, summary } = await callTool(rootAgent, 'stage0_deny')
      assert(result.isError === true, `expected error result, got ${JSON.stringify(summary)}`)
      assert(summary.content.includes('stage0: denied by pre-execute'), `unexpected content: ${summary.content}`)
      assert(!bodyCalls.includes('stage0_deny'), 'denied tool body must not execute')
      return summary
    })

    await check('pre-execute delegate to next()', async () => {
      const { result, summary } = await callTool(rootAgent, 'stage0_delegate')
      assert(result.isError === false, `expected success result, got ${JSON.stringify(summary)}`)
      assert(bodyCalls.includes('stage0_delegate'), 'delegated tool body must execute')
      assert(summary.content.includes('executed:stage0_delegate'), `unexpected content: ${summary.content}`)
      return summary
    })

    await check('pre-execute allow', async () => {
      const { result, summary } = await callTool(rootAgent, 'stage0_allow')
      assert(result.isError === false, `expected success result, got ${JSON.stringify(summary)}`)
      assert(bodyCalls.includes('stage0_allow'), 'allowed tool body must execute')
      return summary
    })

    await check('pre-execute ask through ctx.approval', async () => {
      rootAgent.session.append('turn/start', { turn: 1 })
      try {
        const { result, summary } = await callTool(rootAgent, 'stage0_ask', AbortSignal.timeout(4000))
        assert(result.isError === false, `expected approved ask to run, got ${JSON.stringify(summary)}`)
        assert(bodyCalls.includes('stage0_ask'), 'approved ask tool body must execute')
        return summary
      } finally {
        rootAgent.session.append('turn/end', { turn: 1, reason: { kind: 'completed' } })
      }
    })

    await check('pre-execute calls ctx.userQuestions.ask and receives an answer', async () => {
      const { result, summary } = await callTool(rootAgent, 'stage0_user_question')
      assert(result.isError === false, `expected answered question to allow, got ${JSON.stringify(summary)}`)
      assert(bodyCalls.includes('stage0_user_question'), 'question-approved tool body must execute')
      return summary
    })

    await check('guard denies after pre-execute approval', async () => {
      const { result, summary } = await callTool(rootAgent, 'stage0_guard_after_approval')
      assert(result.isError === true, `expected guard denial, got ${JSON.stringify(summary)}`)
      assert(summary.content.includes('stage0: guard denied after pre-execute approval'), `unexpected content: ${summary.content}`)
      assert(!bodyCalls.includes('stage0_guard_after_approval'), 'guard-denied tool body must not execute')
      const records = ctx.get('accessGrants')?.recordsSnapshot?.() ?? []
      const pre = records.find((record) => record.kind === 'pre-execute' && record.tool === 'stage0_guard_after_approval')
      const guard = records.find((record) => record.kind === 'guard' && record.tool === 'stage0_guard_after_approval')
      assert(pre?.decision === 'allow', `expected pre-execute allow record, got ${JSON.stringify(pre)}`)
      assert(guard?.decision === 'deny', `expected guard deny record, got ${JSON.stringify(guard)}`)
      return { summary, pre, guard }
    })

    await check('subagent cannot call userQuestions.ask (DELEGATED_CALLER)', async () => {
      const { result, summary } = await callTool(childAgent, 'stage0_user_question')
      assert(result.isError === true, `expected subagent denial, got ${JSON.stringify(summary)}`)
      assert(summary.content.includes('DELEGATED_CALLER'), `expected DELEGATED_CALLER in ${summary.content}`)
      assert(!bodyCalls.includes('stage0_user_question') || bodyCalls.filter(n => n === 'stage0_user_question').length === 1,
        'subagent-denied tool body must not execute')
      return summary
    })

    await check('subagent identity and parentSession chain are resolved', async () => {
      await callTool(rootAgent, 'stage0_delegate')
      await callTool(childAgent, 'stage0_delegate')
      const records = ctx.get('accessGrants')?.recordsSnapshot?.() ?? []
      const rootRecord = [...records].reverse().find(record => record.kind === 'pre-execute' && record.tool === 'stage0_delegate' && record.identity?.sessionId === rootId)
      const childRecord = [...records].reverse().find(record => record.kind === 'pre-execute' && record.tool === 'stage0_delegate' && record.identity?.sessionId === childId)
      assert(rootRecord?.identity?.role === 'main', `expected root role main, got ${JSON.stringify(rootRecord)}`)
      assert(rootRecord?.identity?.chain?.[0] === rootId, `expected root chain to start with root id, got ${JSON.stringify(rootRecord)}`)
      assert(childRecord?.identity?.role === 'subagent', `expected child role subagent, got ${JSON.stringify(childRecord)}`)
      assert(childRecord?.identity?.origin === 'subagent', `expected child origin subagent, got ${JSON.stringify(childRecord)}`)
      assert(childRecord?.identity?.parentSession === rootId, `expected parentSession root id, got ${JSON.stringify(childRecord)}`)
      assert(childRecord?.identity?.delegationDepth === 1, `expected delegationDepth 1, got ${JSON.stringify(childRecord)}`)
      assert(childRecord?.identity?.chain?.[0] === childId && childRecord?.identity?.chain?.[1] === rootId,
        `expected child chain [child, root], got ${JSON.stringify(childRecord)}`)
      return { root: rootRecord.identity, child: childRecord.identity }
    })

    await check('owner-only Remote ping succeeds for owner', async () => {
      const value = await ctx.typertGateway.invoke({
        namespace: 'accessGrants',
        method: 'ping',
        args: {},
        peer: ctx.connection.browserPeer,
      })
      assert(value?.ok === true && value?.plugin === 'dsh-access-grants', `unexpected ping result: ${JSON.stringify(value)}`)
      return value
    })

    await check('owner-only Remote snapshot returns records', async () => {
      const value = await ctx.typertGateway.invoke({
        namespace: 'accessGrants',
        method: 'snapshot',
        args: {},
        peer: ctx.connection.browserPeer,
      })
      assert(value?.plugin === 'dsh-access-grants', `unexpected snapshot plugin: ${JSON.stringify(value)}`)
      assert(Array.isArray(value?.grants) && value.grants.length === 0, 'grants must be empty in Stage 0')
      assert(Array.isArray(value?.records) && value.records.length > 0, 'expected recorded observations')
      return { plugin: value.plugin, recordCount: value.records.length }
    })

    await check('non-owner Remote ping is denied', async () => {
      nonOwnerPeer = ctx.connection.createPeer({
        principal: { kind: 'stage0-non-owner' },
        interactions: 'none',
      })
      try {
        await ctx.typertGateway.invoke({
          namespace: 'accessGrants',
          method: 'ping',
          args: {},
          peer: nonOwnerPeer,
        })
      } catch (error) {
        const code = error && typeof error === 'object' ? (error.code ?? null) : null
        assert(typeof code === 'string' && code.includes('remote-access/denied'),
          `expected remote-access/denied, got code=${String(code)} error=${String(error?.message ?? error)}`)
        return { code, message: error.message }
      }
      throw new Error('non-owner call unexpectedly succeeded')
    })

    const failed = checks.filter(checkResult => !checkResult.ok)
    await writeReport(reportPath, {
      ok: failed.length === 0,
      plugin: 'dsh-access-grants',
      checks,
      bodyCalls,
    })
  } finally {
    try { await nonOwnerPeer?.dispose?.() } catch {}
    try { await childHandle?.dispose?.() } catch {}
    try { await rootHandle?.dispose?.() } catch {}
    for (const dispose of disposers.reverse()) {
      try { dispose() } catch {}
    }
  }
}
