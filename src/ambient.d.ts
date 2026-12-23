/**
 * Minimal ambient declarations for the two DSH peer modules imported at runtime.
 * See docs/SPIKE.md for the source contracts from DSH 0.3.0-rc.4.
 */

declare module '@deepseek-ai/schemastery' {
  export interface Schema<T = unknown> {
    default(value: T): Schema<T>
    required(): Schema<T>
    min(value: number): Schema<T>
    max(value: number): Schema<T>
    pattern(value: RegExp): Schema<T>
    description(text: string | Record<string, string>): Schema<T>
    comment(text: string): Schema<T>
    hidden(value?: boolean): Schema<T>
  }

  export interface SchemaFactory {
    string(): Schema<string>
    number(): Schema<number>
    natural(): Schema<number>
    boolean(): Schema<boolean>
    array<T>(inner: Schema<T>): Schema<T[]>
    union<T extends readonly unknown[]>(list: T): Schema<any>
    object(dict: Record<string, Schema<any>>): Schema<any>
  }

  const defaultSchema: SchemaFactory
  export default defaultSchema
}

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
