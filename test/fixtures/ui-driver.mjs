/**
 * Stage 3 manual browser-e2e driver (loaded only into a temporary DSH profile).
 *
 * Registers deterministic test tools and executes commands written to
 * UI_DRIVER_COMMAND as JSON, reporting outcomes atomically to UI_DRIVER_REPORT.
 * It never runs inside the plugin; the browser test drives the real Web UI.
 */

import { randomUUID } from 'node:crypto'
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises'
import path from 'node:path'

export const name = 'ui-driver'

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
  const reportPath = process.env.UI_DRIVER_REPORT
  const commandPath = process.env.UI_DRIVER_COMMAND
  const workspace = process.env.UI_DRIVER_WORKSPACE
  if (!reportPath || !commandPath || !workspace) return

  const state = {
    lastCommandId: null,
    commands: [],
    bodyCalls: [],
    sessions: {},
    errors: [],
  }
  const handles = new Map()
  const disposers = []
  let processing = false

  function registerTools() {
    const tools = [
      { name: 'ag_read', properties: { file_path: { type: 'string' } }, required: ['file_path'] },
      { name: 'ag_edit', properties: { file_path: { type: 'string' } }, required: ['file_path'] },
      { name: 'ag_exec', properties: { command: { type: 'string' } }, required: ['command'] },
      { name: 'ag_echo', properties: {}, required: [] },
    ]
    for (const tool of tools) {
      disposers.push(ctx.tools.register({
        name: tool.name,
        description: `UI e2e test tool ${tool.name}.`,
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
          state.bodyCalls.push(tool.name)
          return `executed:${tool.name}`
        },
      }))
    }
  }

  async function runCommand(command) {
    if (command.type === 'create-session') {
      const sessionId = typeof command.sessionId === 'string' && command.sessionId.length > 0
        ? command.sessionId
        : `ui-e2e-${randomUUID()}`
      if (!handles.has(sessionId)) {
        const handle = await ctx.agents.create({
          sessionId,
          meta: { cwd: typeof command.cwd === 'string' ? command.cwd : workspace },
        })
        handles.set(sessionId, handle)
        state.sessions[sessionId] = {
          id: sessionId,
          header: handle.agent.session.header,
        }
      }
      return { sessionId, header: handles.get(sessionId).agent.session.header }
    }
    if (command.type === 'resume-session') {
      const sessionId = String(command.sessionId)
      if (!handles.has(sessionId)) {
        const handle = await ctx.agents.resume({ resumeSessionId: sessionId })
        handles.set(sessionId, handle)
        state.sessions[sessionId] = {
          id: sessionId,
          header: handle.agent.session.header,
        }
      }
      return { sessionId, header: handles.get(sessionId).agent.session.header }
    }
    if (command.type === 'controller-create') {
      const controller = ctx.get('sessionController')
      if (controller === undefined) throw new Error('sessionController service is unavailable')
      const request = {}
      if (typeof command.sessionId === 'string') request.sessionId = command.sessionId
      if (typeof command.workspaceId === 'string') request.workspaceId = command.workspaceId
      else if (typeof command.cwd === 'string') request.cwd = command.cwd
      const created = await controller.create(request)
      const agent = ctx.agents.get(created.sessionId)
      if (agent === undefined) throw new Error(`created session ${String(created.sessionId)} has no live agent`)
      const handle = { agent, dispose: async () => { try { await agent.dispose?.() } catch {} } }
      handles.set(created.sessionId, handle)
      state.sessions[created.sessionId] = {
        id: created.sessionId,
        header: agent.session.header,
      }
      return { sessionId: created.sessionId, agentPreset: created.agentPreset ?? null, header: agent.session.header }
    }
    if (command.type === 'append-turn') {
      const handle = handles.get(command.sessionId)
      if (handle === undefined) throw new Error(`unknown session ${String(command.sessionId)}`)
      const session = handle.agent.session
      session.append('turn/start', { turn: 1 })
      await ctx.sessions.flush(session)
      session.append('turn/end', { turn: 1, reason: { kind: 'completed' } })
      await ctx.sessions.flush(session)
      return { appended: command.sessionId }
    }
    if (command.type === 'call') {
      const handle = handles.get(command.sessionId)
      if (handle === undefined) throw new Error(`unknown session ${String(command.sessionId)}`)
      const callId = typeof command.callId === 'string' && command.callId.length > 0
        ? command.callId
        : `call-${randomUUID()}`
      const args = command.args ?? {}
      const batch = await ctx.tools.execute({
        calls: [{ type: 'tool-call', id: callId, name: String(command.tool), arguments: JSON.stringify(args) }],
        signal: AbortSignal.timeout(typeof command.timeoutMs === 'number' ? command.timeoutMs : 180000),
        agent: handle.agent,
      })
      const entry = batch.results[0]
      if (entry === undefined) throw new Error(`no result for ${String(command.tool)}`)
      return { callId, summary: summarizeResult(entry.result) }
    }
    if (command.type === 'remote') {
      const method = String(command.method)
      const noArgs = method === 'ping' || method === 'getPolicy' || method === 'reloadPolicy'
      const args = noArgs ? {} : { request: command.request ?? {} }
      const value = await ctx.typertGateway.invoke({
        namespace: 'accessGrants',
        method,
        args,
        peer: ctx.connection.browserPeer,
      })
      return { value }
    }
    if (command.type === 'dispose') {
      try { await handles.get(command.sessionId)?.dispose?.() } catch {}
      handles.delete(command.sessionId)
      delete state.sessions[command.sessionId]
      return { disposed: command.sessionId }
    }
    throw new Error(`unknown command type ${String(command.type)}`)
  }

  async function tick() {
    if (processing) return
    let raw
    try {
      raw = await readFile(commandPath, 'utf8')
    } catch {
      return
    }
    let command
    try {
      command = JSON.parse(raw)
    } catch {
      return
    }
    if (!command || typeof command !== 'object' || typeof command.id !== 'string') return
    if (command.id === state.lastCommandId) return
    processing = true
    try {
      await rm(commandPath, { force: true })
      let result
      let ok = true
      let error = null
      try {
        result = await runCommand(command)
      } catch (cause) {
        ok = false
        error = cause instanceof Error ? (cause.stack ?? cause.message) : String(cause)
        state.errors.push({ id: command.id, error })
      }
      state.lastCommandId = command.id
      state.commands.push({ id: command.id, type: command.type, ok, result: result ?? null, error })
      await writeReport(reportPath, { ok: true, ...state })
    } finally {
      processing = false
    }
  }

  registerTools()
  setTimeout(() => { void tick() }, 200)
  const timer = setInterval(() => { void tick() }, 150)
  ctx.effect(() => () => {
    clearInterval(timer)
    for (const dispose of disposers.splice(0).reverse()) {
      try { dispose() } catch {}
    }
    for (const handle of handles.values()) {
      try { void handle?.dispose?.() } catch {}
    }
  }, 'ui-driver: cleanup')

  writeReport(reportPath, {
    ok: true,
    ready: true,
    lastCommandId: null,
    commands: [],
    bodyCalls: [],
    sessions: {},
    errors: [],
  }).catch(() => undefined)
  void mkdir(path.dirname(reportPath), { recursive: true }).catch(() => undefined)
}
