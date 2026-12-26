import { SubcCallError, type BindIdentity, type SubcClient } from '@cortexkit/subc-client'
import { asCredentialError, type ClaustrumCredentialError, hasCredentialError, isReadableRefusal } from './errors.js'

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
 * - `reopen_after_pause`: the same, after a pause that you choose. Make it longer each time.
 * - `reconnect`: connect again, read `listScoped`, then open a new watch.
 * - `poll`: this vault has no watch. Poll `listScoped`.
 * - `stop`: open no new watch.
 *
 * A refusal is judged by its class, not its code: `transient` may pass without a person, but
 * nobody can say when; every other class needs a person. The original error stays in
 * `outcome.error`.
 *
 * A watch whose `closed` rejects has no outcome: stop, and report the error.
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

/** `closed` rejects with this when the vault sent something unreadable, or the callback threw. */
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

function parseReply(body: Uint8Array): unknown {
  try { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body)) } catch { return undefined }
}

/**
 * The refusal in an answer of the vault, or an error for an answer that can't be judged: it
 * isn't a refusal, or it lacks a code or a known class. The Rust client draws the same line,
 * so that both give the same advice.
 */
function decodeRefusal(
  reply: unknown,
  logUnknownClass: (errorClass: string) => void,
): ClaustrumCredentialError | ScopedWatchError {
  const error = asCredentialError(reply, 'invalid_response', logUnknownClass)
  return isReadableRefusal(reply) ? error : new ScopedWatchError('invalid_response')
}

/**
 * How a failed request ends the watch. A reply that isn't JSON came over a connection that
 * works, so a new connection won't help; the SDK passes the parser's error on, for a call as
 * the cause of its own. Every other failure is a lost connection.
 */
function afterFailedRequest(error: unknown): ScopedWatchOutcome | ScopedWatchError {
  const cause = error instanceof SubcCallError ? error.cause : error
  return cause instanceof SyntaxError ? new ScopedWatchError('invalid_response') : { kind: 'transport_lost', error }
}

/** What a watch needs from the client that opens it. */
type WatchHost = {
  /** Reads the list once, with the watch's own enrollment, and gives the reply as it came. */
  readList: () => Promise<unknown>
  /** Throws for a reply that isn't a listing. */
  decodeList: (reply: unknown) => unknown
  /** The vault sent a notice or a final reply, so the connection of this watch works. */
  heard: () => void
  logUnknownClass: (errorClass: string) => void
}

export function openScopedWatch(
  client: Pick<SubcClient, 'routeOpen' | 'subscribe' | 'closeRoute'>,
  identity: BindIdentity,
  onNotice: (notice: ScopedWatchNotice) => void,
  options: ScopedWatchOptions,
  host: WatchHost,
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
  // The one list read that explains an ending without a reason: the vault either refuses this
  // caller, or serves it and just has no room for a watch now. The SDK limits its time.
  const confirmWithList = async (): Promise<void> => {
    let reply: unknown
    try { reply = await host.readList() }
    catch (error) { finish(afterFailedRequest(error)); return }
    if (hasCredentialError(reply)) {
      const error = decodeRefusal(reply, host.logUnknownClass)
      finish(error instanceof ScopedWatchError ? error : { kind: 'refused', error })
      return
    }
    try { host.decodeList(reply) } catch { finish(new ScopedWatchError('invalid_response')); return }
    finish({ kind: 'not_accepting' })
  }
  void (async () => {
    try {
      route = await client.routeOpen(
        { kind: 'management_surface', module_id: 'claustrum' }, identity, { consumerIdentity: null },
      )
      if (settled) { await client.closeRoute(route); return }
      subscription = client.subscribe(route, request, (bytes) => {
        if (settled) return
        host.heard()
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
      if (end?.kind !== 'response') {
        if (notices > 0) finish({ kind: 'ended' })
        else await confirmWithList()
        return
      }
      host.heard()
      const refusal = decodeRefusal(parseReply(end.body), host.logUnknownClass)
      if (refusal instanceof ScopedWatchError) finish(refusal)
      // Before the first notice, `not_found` doesn't tell a caller without permission from a
      // vault that has no room for another watch. The list does.
      else if (notices === 0 && refusal.code === 'not_found') await confirmWithList()
      else finish({ kind: 'refused', error: refusal })
    } catch (error) {
      const code = error !== null && typeof error === 'object' && 'code' in error ? error.code : undefined
      finish(code === 'unknown_method' ? { kind: 'unsupported' } : afterFailedRequest(error))
    }
  })()
  return { stop: () => finish({ kind: 'stopped' }), closed }
}
