/**
 * Minimal ambient declarations for the two DSH peer modules imported at runtime.
 * See docs/SPIKE.md for the source contracts from DSH 0.3.0-rc.4.
 */

declare module '@deepseek-ai/dsh-typert-protocol' {
  import type { HostContext } from './dsh-types.ts'

  export interface TypertGatewayBinding {
    readonly service: object
    readonly serviceKey: string
    readonly namespace: string
  }

  export abstract class TypertRemoteService {
    protected readonly ctx: HostContext
    readonly typertRemote: TypertGatewayBinding
    protected constructor(ctx: HostContext, serviceKey: string, options?: { readonly namespace?: string })
  }

  export function Remote<This extends object, Args extends unknown[], Result>(
    method: (this: This, ...args: Args) => Result,
    context: ClassMethodDecoratorContext<This, (this: This, ...args: Args) => Result>,
  ): void

  export function Remote(name: string): <This extends object, Args extends unknown[], Result>(
    method: (this: This, ...args: Args) => Result,
    context: ClassMethodDecoratorContext<This, (this: This, ...args: Args) => Result>,
  ) => void

  export function principalOf(invocation: unknown): { readonly kind: string } | undefined

  export class RemoteError extends Error {
    constructor(code: string, message: string, details?: object, options?: ErrorOptions)
  }
}
