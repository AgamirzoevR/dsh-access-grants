/**
 * dsh-access-grants host entry (Stage 0 spike).
 *
 * Function-plugin exports: `name`, `inject`, `apply`; no default export.
 * Stage 0 proves the DSH seams (pre-execute, guard, userQuestions, owner-only
 * Remote, SessionHeader identity/lineage); policy and grant storage arrive in
 * later stages.
 */

import { principalOf, Remote, TypertRemoteService } from '@deepseek-ai/dsh-typert-protocol'
import type {
  AskUserQuestionAnswer,
  HostContext,
  PreToolDecision,
  SessionHeader,
  SessionLike,
  SettingsService,
  ToolExecution,
  ToolsService,
  UserQuestionsService,
} from './dsh-types.ts'
import { identifyAgent, type AgentIdentity } from './identity.ts'

/** Cordis plugin name. */
export const name = 'access-grants'

/** Required host service: tool pipeline hooks. */
export const inject = ['tools']

const PLUGIN_ID = 'dsh-access-grants'

const STAGE0_DENY = 'stage0_deny'
const STAGE0_DELEGATE = 'stage0_delegate'
const STAGE0_ALLOW = 'stage0_allow'
const STAGE0_ASK = 'stage0_ask'
const STAGE0_USER_QUESTION = 'stage0_user_question'
const STAGE0_GUARD_AFTER_APPROVAL = 'stage0_guard_after_approval'

const STAGE0_TOOLS = new Set<string>([
  STAGE0_DENY,
  STAGE0_DELEGATE,
  STAGE0_ALLOW,
  STAGE0_ASK,
  STAGE0_USER_QUESTION,
  STAGE0_GUARD_AFTER_APPROVAL,
])

const GUARD_DENIED_TOOLS = new Set<string>([STAGE0_GUARD_AFTER_APPROVAL])

/** One structured observation recorded by the spike plugin. */
export interface SpikeRecord {
  readonly kind: 'pre-execute' | 'guard'
  readonly tool: string
  readonly callId?: string
  readonly identity?: AgentIdentity
  readonly decision?: string
  readonly reason?: string
}

/** Snapshot returned by the spike Remote method. */
export interface AccessGrantsSnapshot {
  readonly plugin: typeof PLUGIN_ID
  readonly grants: readonly never[]
  readonly records: readonly SpikeRecord[]
}

/** Owner-only Host Remote service used by the Stage 0 spike and later UI. */
export class AccessGrantsService extends TypertRemoteService {
  private readonly records: SpikeRecord[] = []

  constructor(ctx: HostContext) {
    super(ctx, 'accessGrants')
  }

  /** Confirm the owner-only Remote path and return plugin identity. */
  @Remote
  ping(): { readonly ok: true; readonly plugin: typeof PLUGIN_ID } {
    this.assertOwner()
    return { ok: true, plugin: PLUGIN_ID }
  }

  /** Return Stage 0 observations; grants remain empty until Stage 2. */
  @Remote
  snapshot(): AccessGrantsSnapshot {
    this.assertOwner()
    return { plugin: PLUGIN_ID, grants: [], records: [...this.records] }
  }

  /** Record one spike observation. */
  record(entry: SpikeRecord): void {
    this.records.push(entry)
  }

  /** Plain in-process read used by integration checks. */
  recordsSnapshot(): readonly SpikeRecord[] {
    return [...this.records]
  }

  private assertOwner(): void {
    const principal = principalOf((this.ctx as HostContext & { invocation?: unknown }).invocation)
    if (principal !== undefined) {
      throw new Error('access-grants: Remote methods are owner-only')
    }
  }
}

function sessionLookup(ctx: HostContext): (id: string) => SessionLike | undefined {
  const sessions = ctx.get('sessions') as { get?: (id: string) => SessionLike | undefined } | undefined
  return (id) => sessions?.get?.(id)
}

function identityOf(ctx: HostContext, exec: ToolExecution): AgentIdentity | undefined {
  if (exec.agent === undefined) return undefined
  const header: SessionHeader = exec.agent.session.header
  return identifyAgent(header, sessionLookup(ctx))
}

function deny(reason: string, code = 'ACCESS_GRANTS_DENIED'): PreToolDecision {
  return { kind: 'deny', reason, info: { name: 'AccessGrantsDenied', code } }
}

function answerAllows(answer: AskUserQuestionAnswer, questionId: string): boolean {
  const item = answer.answers.find(candidate => candidate.id === questionId)
  return item !== undefined && item.selected.includes('Allow') && item.custom === undefined
}

async function askForAllowance(
  ctx: HostContext,
  exec: ToolExecution,
  tool: string,
): Promise<{ readonly allow: boolean; readonly reason?: string }> {
  const questions = ctx.get('userQuestions') as UserQuestionsService | undefined
  if (questions === undefined) return { allow: false, reason: 'userQuestions service is unavailable' }
  if (exec.agent === undefined) return { allow: false, reason: 'tool call has no live agent' }
  const questionId = `${tool}:approval`
  const question = {
    id: questionId,
    header: 'Access grants (Stage 0)',
    question: `Allow ${tool} to run?`,
    detail: 'Stage 0 spike question sent from tools/pre-execute.',
    options: [{ label: 'Allow' }, { label: 'Deny' }],
    intent: {
      kind: 'approval' as const,
      approve: 'Allow',
      reject: 'Deny',
      display: {
        question: {
          en: `Allow ${tool} to run?`,
          ru: `Разрешить выполнение ${tool}?`,
        },
        detail: {
          en: 'Stage 0 spike question sent from tools/pre-execute.',
          ru: 'Тестовый вопрос Этапа 0, отправленный из tools/pre-execute.',
        },
      },
    },
  }
  try {
    const answer = await questions.ask({
      agent: exec.agent,
      questions: [question],
      ...(exec.signal === undefined ? {} : { signal: exec.signal }),
    })
    if (answerAllows(answer, questionId)) return { allow: true }
    return { allow: false, reason: 'the user did not allow the call' }
  } catch (error: unknown) {
    const code = typeof error === 'object' && error !== null && 'code' in error
      ? String((error as { code: unknown }).code)
      : 'PROVIDER_ERROR'
    const message = error instanceof Error ? error.message : String(error)
    return { allow: false, reason: `userQuestions.ask failed (${code}): ${message}` }
  }
}

/**
 * Mount the Stage 0 host spike.
 * @param ctx - plugin context carrying the tools service.
 */
export function apply(ctx: HostContext): void {
  const service = new AccessGrantsService(ctx)

  // Declare that this plugin ships its own Settings page rather than an auto form.
  ctx.inject(['settings'], (scope) => {
    const settings = scope.get('settings') as SettingsService | undefined
    if (settings === undefined) return
    scope.effect(() => settings.configure({ auto: false }, ctx.fiber), 'access-grants: settings presentation')
  })

  const tools = ctx.get('tools') as ToolsService | undefined
  if (tools === undefined) throw new Error('access-grants: tools service is required')

  ctx.effect(() => ctx.on('tools/pre-execute', async (exec, next) => {
    if (!STAGE0_TOOLS.has(exec.name)) return next()
    const identity = identityOf(ctx, exec)
    const recordBase = {
      kind: 'pre-execute' as const,
      tool: exec.name,
      ...(exec.callId === undefined ? {} : { callId: exec.callId }),
      ...(identity === undefined ? {} : { identity }),
    }

    try {
      switch (exec.name) {
        case STAGE0_DENY: {
          service.record({ ...recordBase, decision: 'deny', reason: 'stage0: denied by pre-execute' })
          return deny('stage0: denied by pre-execute')
        }
        case STAGE0_ASK: {
          service.record({ ...recordBase, decision: 'ask' })
          return {
            kind: 'ask',
            reason: 'stage0: approval requested',
            displayReason: {
              en: `Stage 0 asks for approval to run ${exec.name}.`,
              ru: `Этап 0 запрашивает подтверждение для ${exec.name}.`,
            },
          }
        }
        case STAGE0_ALLOW: {
          service.record({ ...recordBase, decision: 'allow' })
          return { kind: 'allow' }
        }
        case STAGE0_DELEGATE: {
          service.record({ ...recordBase, decision: 'delegate' })
          return next()
        }
        case STAGE0_USER_QUESTION:
        case STAGE0_GUARD_AFTER_APPROVAL: {
          const outcome = await askForAllowance(ctx, exec, exec.name)
          if (outcome.allow) {
            service.record({ ...recordBase, decision: 'allow' })
            return { kind: 'allow' }
          }
          const reason = outcome.reason ?? 'the user did not allow the call'
          service.record({ ...recordBase, decision: 'deny', reason })
          return deny(`stage0: ${reason}`, 'ACCESS_GRANTS_ASK_DENIED')
        }
        default: {
          return next()
        }
      }
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error)
      service.record({ ...recordBase, decision: 'deny', reason: message })
      return deny(`stage0: pre-execute failed: ${message}`, 'ACCESS_GRANTS_INTERNAL')
    }
  }), 'access-grants: pre-execute')

  ctx.effect(() => tools.guard((exec) => {
    if (!STAGE0_TOOLS.has(exec.name)) return undefined
    const identity = identityOf(ctx, exec)
    const recordBase = {
      kind: 'guard' as const,
      tool: exec.name,
      ...(exec.callId === undefined ? {} : { callId: exec.callId }),
      ...(identity === undefined ? {} : { identity }),
    }
    if (GUARD_DENIED_TOOLS.has(exec.name)) {
      const reason = 'stage0: guard denied after pre-execute approval'
      service.record({ ...recordBase, decision: 'deny', reason })
      return reason
    }
    service.record({ ...recordBase, decision: 'allow' })
    return undefined
  }), 'access-grants: guard')
}
