import type { BindIdentity, SubcClient } from '@cortexkit/subc-client'
import { asCredentialError, ClaustrumCredentialError, hasCredentialError } from './errors.js'

export type ScopedWatchNotice = {
  kind: 'changed'
  epoch: string
  seq: number
  view: string
  keys: string
}

export type ScopedWatchOutcome =
  | { kind: 'refused'; error: ClaustrumCredentialError }
  | { kind: 'ended' }
  | { kind: 'not_accepting' }
  | { kind: 'transport_lost'; error: unknown }
  | { kind: 'unsupported' }
  | { kind: 'stopped' }

/** What a caller does after a watch has ended; see `scopedWatchNext`. */
export type ScopedWatchNext = 'reopen' | 'reopen_after_pause' | 'reconnect' | 'poll' | 'stop'

/**
 * What to do after a watch has ended.
 *
 * - `reopen`: read `listScoped`, then open one new watch.
 * - `reopen_after_pause`: the same, after a pause that you choose.
 * - `reconnect`: connect again, read `listScoped`, then open a new watch.
 * - `poll`: this vault has no watch. Poll `listScoped`.
 * - `stop`: open no new watch.
 *
 * A refusal is judged by its class, not its code: `transient` passes by itself, every other
 * class needs a person. The original error stays in `outcome.error`.
 */
export function scopedWatchNext(outcome: ScopedWatchOutcome): ScopedWatchNext {
  switch (outcome.kind) {
    case 'refused': return outcome.error.class === 'transient' ? 'reopen_after_pause' : 'stop'
    case 'ended': return 'reopen'
    case 'not_accepting': return 'reopen_after_pause'
    case 'transport_lost': return 'reconnect'
    case 'unsupported': return 'poll'
    case 'stopped': return 'stop'
  }
}

export class ScopedWatchError extends Error {
  constructor(readonly code: 'invalid_notice' | 'callback_failed' | 'invalid_response') {
    super(`Scoped watch failed: ${code}`)
    this.name = 'ScopedWatchError'
  }
}

export type ScopedWatch = { stop(): void; closed: Promise<ScopedWatchOutcome> }
export type ScopedWatchOptions = { enrollmentToken?: string }

/** Decode only the notice schema; sequence gaps and new epochs belong to the consumer. */
export function decodeScopedWatchNotice(bytes: Uint8Array): ScopedWatchNotice {
  try {
    const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
    if (
      value === null || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).sort().join(',') !== 'epoch,keys,kind,seq,view' ||
      value.kind !== 'changed' || typeof value.epoch !== 'string' || value.epoch.length === 0 ||
      !Number.isSafeInteger(value.seq) || value.seq <= 0 ||
      typeof value.view !== 'string' || typeof value.keys !== 'string'
    ) throw new ScopedWatchError('invalid_notice')
    return value
  } catch {
    throw new ScopedWatchError('invalid_notice')
  }
}

/** The coded refusal in a watch's final reply; undefined for a reply that carries none. */
function finalRefusal(
  body: Uint8Array,
  logUnknownClass: (errorClass: string) => void,
): ClaustrumCredentialError | undefined {
  let reply: unknown
  try { reply = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body)) } catch { return undefined }
  if (!hasCredentialError(reply)) return undefined
  const error = asCredentialError(reply, 'invalid_response', logUnknownClass)
  return error.code === 'invalid_response' ? undefined : error
}

export function openScopedWatch(
  client: Pick<SubcClient, 'routeOpen' | 'subscribe' | 'closeRoute'>,
  identity: BindIdentity,
  onNotice: (notice: ScopedWatchNotice) => void,
  options: ScopedWatchOptions,
  readScoped: () => Promise<unknown>,
  logUnknownClass: (errorClass: string) => void,
): ScopedWatch {
  const request = {
    method: 'auth.watch_scoped',
    params: options.enrollmentToken === undefined ? {} : { enrollment_token: options.enrollmentToken },
  }
  let settled = false
  let notices = 0
  let subscription: ReturnType<SubcClient['subscribe']> | undefined
  let route: Awaited<ReturnType<SubcClient['routeOpen']>> | undefined
  let resolve!: (outcome: ScopedWatchOutcome) => void
  let reject!: (error: ScopedWatchError) => void
  const closed = new Promise<ScopedWatchOutcome>((yes, no) => { resolve = yes; reject = no })
  const finish = (outcome: ScopedWatchOutcome | ScopedWatchError): void => {
    if (settled) return
    settled = true
    subscription?.unsubscribe()
    if (route) void client.closeRoute(route).catch(() => {})
    if (outcome instanceof ScopedWatchError) reject(outcome)
    else resolve(outcome)
  }
  void (async () => {
    try {
      route = await client.routeOpen(
        { kind: 'management_surface', module_id: 'claustrum' }, identity, { consumerIdentity: null },
      )
      if (settled) { await client.closeRoute(route); return }
      subscription = client.subscribe(route, request, (bytes) => {
        if (settled) return
        let notice: ScopedWatchNotice
        try { notice = decodeScopedWatchNotice(bytes) }
        catch { finish(new ScopedWatchError('invalid_notice')); return }
        notices++
        try { onNotice(notice) }
        catch { finish(new ScopedWatchError('callback_failed')) }
      })
      // On an Error frame, closed rejects with the coded error even when SUBC 0.28 reports
      // route_dead on ended.
      await subscription.closed
      // `ended` keeps the final reply that `closed` drops. A caller's own stand-in for the
      // SUBC client may lack it; its close then says nothing, like a plain stream end.
      const end = await subscription.ended
      if (settled) return
      const refusal = end?.kind === 'response' ? finalRefusal(end.body, logUnknownClass) : undefined
      // Before the first notice, `not_found` doesn't tell a caller without permission from a
      // vault that has no room for another watch. The list does.
      if (refusal && (notices > 0 || refusal.code !== 'not_found')) finish({ kind: 'refused', error: refusal })
      else if (notices > 0) finish({ kind: 'ended' })
      else {
        try { await readScoped(); finish({ kind: 'not_accepting' }) }
        catch (error) {
          if (error instanceof ClaustrumCredentialError && error.code !== 'invalid_response') {
            finish({ kind: 'refused', error })
          } else if (error instanceof ClaustrumCredentialError) finish(new ScopedWatchError('invalid_response'))
          else finish({ kind: 'transport_lost', error })
        }
      }
    } catch (error) {
      const code = error !== null && typeof error === 'object' && 'code' in error ? error.code : undefined
      finish(code === 'unknown_method' ? { kind: 'unsupported' } : { kind: 'transport_lost', error })
    }
  })()
  return { stop: () => finish({ kind: 'stopped' }), closed }
}
