/**
 * Minimal structural contracts for the DSH/Cordis surfaces this plugin uses.
 *
 * These declarations are intentionally local so the repository type-checks
 * without installing DSH packages. They mirror the public contracts documented
 * by DSH 0.2.2-rc.1 and 0.3.0-rc.4; see docs/SPIKE.md and docs/adr/0001.
 */

import type { ApprovalQuestionMetadata } from './shared/approval.ts'

/** Immutable Session creation metadata (fields shared by both target DSH versions). */
export interface SessionHeader {
  readonly version: number
  readonly id: string
  readonly createdAt: number
  readonly cwd?: string
  readonly parentSession?: string
  readonly isSeeded: boolean
  readonly origin?: string
  readonly delegationDepth?: number
  readonly agentPreset?: string
}

export interface SessionLike {
  readonly id: string
  readonly header: SessionHeader
}

export interface AgentLike {
  readonly id: string
  readonly session: SessionLike
}

export interface SessionStore {
  get(id: string): SessionLike | undefined
}

export interface ToolExecution {
  readonly name: string
  readonly callId?: string
  readonly arguments?: unknown
  readonly agent?: AgentLike
  readonly signal?: AbortSignal
}

export interface ToolErrorInfo {
  readonly name: string
  readonly code: string
  readonly reason?: string
}

export type PreToolDecision =
  | { readonly kind: 'allow' }
  | { readonly kind: 'deny'; readonly reason: string; readonly info?: ToolErrorInfo }
  | { readonly kind: 'cancel' }
  | {
    readonly kind: 'ask'
    readonly reason?: string
    readonly displayReason?: { readonly en: string; readonly [locale: string]: string }
  }

export type PreExecuteListener = (
  exec: ToolExecution,
  next: () => Promise<PreToolDecision>,
) => Promise<PreToolDecision>

export interface AskUserQuestionOption {
  readonly label: string
  readonly description?: string
}

export interface ApprovalIntent {
  readonly kind: 'approval'
  readonly approve: string
  readonly reject: string
  /** 0.2.2-rc.1 uses `always`, 0.3.0-rc.4 uses `remember`; leave both unset for cross-version calls. */
  readonly always?: string
  readonly remember?: { readonly approve: string; readonly reject: string }
  readonly display?: {
    readonly question: { readonly en: string; readonly [locale: string]: string }
    readonly detail?: { readonly en: string; readonly [locale: string]: string }
    readonly approve?: { readonly en: string; readonly [locale: string]: string }
  }
}

export interface AskUserQuestionItem {
  readonly id: string
  readonly question: string
  readonly detail?: string
  readonly header?: string
  readonly options?: readonly AskUserQuestionOption[]
  readonly multiSelect?: boolean
  readonly intent?: ApprovalIntent
  /** Plugin-owned JSON-safe metadata forwarded unchanged by DSH to the owner UI. */
  readonly accessGrantsApproval?: ApprovalQuestionMetadata
}

export interface AskUserQuestionRequest {
  readonly agent: AgentLike
  readonly questions: readonly AskUserQuestionItem[]
  readonly signal?: AbortSignal
}

export interface AskUserQuestionAnswerItem {
  readonly id: string
  readonly selected: readonly string[]
  readonly custom?: string
}

export interface AskUserQuestionAnswer {
  readonly answers: readonly AskUserQuestionAnswerItem[]
}

export interface UserQuestionsService {
  ask(request: AskUserQuestionRequest): Promise<AskUserQuestionAnswer>
}

export interface ToolsService {
  guard(guard: (exec: ToolExecution) => string | undefined): () => void
}

export interface SettingsService {
  configure(presentation: { readonly auto?: boolean }, owner: unknown): () => void
}

export interface ListenerOptions {
  readonly prepend?: boolean
  readonly global?: boolean
}

export interface FiberLike {
  readonly uid?: number
}

export interface LoggerLike {
  info(message: string, ...args: readonly unknown[]): void
  warn(message: string, ...args: readonly unknown[]): void
  error(message: string, ...args: readonly unknown[]): void
}

/** Host Cordis Context subset used by the plugin. */
export interface HostContext {
  readonly fiber: FiberLike
  readonly logger: LoggerLike
  get(name: string): unknown
  on(event: 'tools/pre-execute', listener: PreExecuteListener, options?: ListenerOptions): () => void
  on(event: string, listener: (...args: never[]) => unknown, options?: ListenerOptions): () => void
  inject(deps: readonly string[], callback: (ctx: HostContext) => void): void
  effect(disposer: () => (() => void | Promise<void>) | void, label?: string): () => void
  provide(name: string, value: unknown): void
}

export type Translate = (key: string, params?: Record<string, unknown>) => string

export interface SlotRegistrationOptions {
  readonly name: string
  readonly id?: string
  readonly key?: string
  readonly order?: number
  readonly priority?: number
  readonly label?: string | (() => string)
  readonly locale?: string
  readonly select?: (owner: never) => unknown
  readonly inject?: (...args: readonly unknown[]) => object
  readonly children?: Record<string, { readonly kind: string; readonly scope: string }>
}

export interface SlotsService {
  inject(name: string, callback: () => () => void): () => void
  register(options: SlotRegistrationOptions, component: unknown): () => void
}

export interface LocaleService {
  register(namespace: string, dictionaries: Record<string, Record<string, string>>): () => void
  bind(namespace: string): Translate
  getLocale?(): { readonly active: string }
}

export interface RemoteResult<T = unknown> {
  readonly ok: boolean
  readonly value?: T
  readonly error?: { readonly code: string; readonly message: string }
}

export interface ClientRemoteService {
  $mount(contribution: unknown): Promise<() => Promise<void>>
}

/** Client Cordis Context subset used by the plugin. */
export interface ClientContext {
  get(name: string): unknown
  effect(disposer: () => (() => void | Promise<void>) | void, label?: string): () => void
  readonly slots: SlotsService
  readonly locale: LocaleService
  readonly remote: ClientRemoteService
}
