import { expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { SubcCallError } from '@cortexkit/subc-client'
import { ClaustrumClient, ClaustrumCredentialError, ScopedWatchError, scopedWatchNext, type ScopedWatchNotice, type ScopedWatchOutcome } from '../index'
import { decodeScopedWatchNotice } from '../watch'
import { rejectionOf } from './settle'

const fixture = JSON.parse(readFileSync(new URL('../../../../crates/credentials-module/tests/fixtures/enrollment_wire_contract.json', import.meta.url), 'utf8'))
// `op` labels sections in the producer fixture; route request bodies use `method`.
const samples: string[] = fixture.operations.find((op: { op: string }) => op.op === 'auth.watch_scoped').success
const encode = (value: unknown) => new TextEncoder().encode(JSON.stringify(value))
const notice = (seq = 1, epoch = 'epoch-a'): ScopedWatchNotice => ({ kind: 'changed', epoch, seq, view: 'view', keys: 'keys' })
const refusal = { result: { error: { code: 'not_found', class: 'permanent' } } }
const pending = { result: { error: { code: 'grant_revocations_pending', class: 'transient' } } }
const goodList = { result: { credentials: [], view: 'view' } }
type WatchFailure = { kind: 'error' | 'route_dead'; code: string; message: string; detail?: unknown }
type WatchEnd = WatchFailure | { kind: 'stream_end' | 'cancelled' } | { kind: 'response'; body: Uint8Array }
type Script = { notices: Uint8Array[]; failure?: WatchFailure; hold?: boolean; reply?: unknown; rawReply?: string }

function isReadRequest(body: unknown): boolean {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) return false
  const keys = Object.keys(body).sort().join(',')
  return (keys === 'method' || keys === 'method,params') &&
    'method' in body && typeof body.method === 'string'
}

// Like the SDK, closed signals success or failure while ended carries the terminal kind.
class WatchDaemon {
  opens: unknown[][] = []
  requests: unknown[] = []
  reads: unknown[][] = []
  cancels = 0
  routesClosed = 0
  scripts: Script[] = []
  reply: unknown = goodList
  /** Replies for the next list reads, before `reply` is used again. */
  replies: unknown[] = []
  /** The bytes of every list reply, in place of `reply`. */
  rawList?: string
  async routeOpen(...args: unknown[]) { this.opens.push(args); return { channel: this.opens.length, epoch: 1 } }
  subscribe(_route: unknown, body: unknown, onEvent: (bytes: Uint8Array) => void) {
    this.requests.push(body)
    const script = this.scripts.shift()!
    let resolve!: () => void
    let end!: (value: WatchEnd) => void
    const ended = new Promise<WatchEnd>((yes) => { end = yes })
    const closed = new Promise<void>((yes, no) => {
      resolve = yes
      const fail = (failure: WatchFailure) => {
        end(failure)
        no(Object.assign(new Error(failure.message), { code: failure.code, detail: failure.detail }))
      }
      queueMicrotask(() => {
        if (!isReadRequest(body)) {
          fail({ kind: 'error', code: 'invalid_request', message: 'request body not decodable' })
          return
        }
        for (const bytes of script.notices) onEvent(bytes)
        if (script.failure) fail(script.failure)
        else if (script.reply !== undefined) { end({ kind: 'response', body: encode(script.reply) }); yes() }
        else if (script.rawReply !== undefined) {
          end({ kind: 'response', body: new TextEncoder().encode(script.rawReply) }); yes()
        }
        else if (!script.hold) { end({ kind: 'stream_end' }); yes() }
      })
    })
    return { closed, ended, unsubscribe: () => { this.cancels++; end({ kind: 'cancelled' }); resolve() } }
  }
  async call(...args: unknown[]) {
    this.reads.push(args)
    if (!isReadRequest({ method: args[1], params: args[2] })) {
      throw Object.assign(new Error('request body not decodable'), { code: 'invalid_request' })
    }
    if (this.rawList !== undefined) {
      try { return JSON.parse(this.rawList) }
      catch (error) { throw new SubcCallError('terminal', 'managed call failed', undefined, error) }
    }
    return this.replies.length > 0 ? this.replies.shift() : this.reply
  }
  async closeRoute() { this.routesClosed++ }
  close() {}
}
async function clientWith(daemon: WatchDaemon) {
  return ClaustrumClient.connect({ connectionFile: '/nonexistent/watch.json', identity: { project_root: '/project' } as never,
    connector: async () => daemon as never, logger: () => {} })
}

test('policyToken sends the exact request and never falls back after a refusal', async () => {
  const daemon = new WatchDaemon()
  const client = await clientWith(daemon)
  const input = { identity: 'github_app:agent', service: 'github', kind: 'add_issue_comment', resource: 'org/r', policyVersion: 1 }
  try {
    daemon.reply = { result: {
      token: 'fixture-token-1', expires_at_ms: 4_102_444_800_000, repositories: ['org/r'],
      permissions: { issues: 'write', pull_requests: 'write' },
    } }
    expect(await client.policyToken(input)).toEqual({
      token: 'fixture-token-1', expiresAtMs: 4_102_444_800_000, repositories: ['org/r'],
      permissions: { issues: 'write', pull_requests: 'write' },
    })
    daemon.reply = { result: { error: { code: 'policy_version_not_active', class: 'permanent' } } }
    expect(await rejectionOf(client.policyToken(input))).toMatchObject({ code: 'policy_version_not_active', class: 'permanent' })
    expect(daemon.reads.map((call) => call.slice(0, 3))).toEqual(Array(2).fill([
      'claustrum', 'credential.policy_token',
      { identity: 'github_app:agent', service: 'github', kind: 'add_issue_comment', resource: 'org/r', policy_version: 1 },
    ]))
    daemon.reply = { result: { error: { code: 'action_digest_unsupported', class: 'permanent' } } }
    const action = 'github.issues.read'
    const actionDigest = 'fixture-digest'
    expect(await rejectionOf(client.policyToken({ ...input, action, actionDigest }))).toMatchObject({
      code: 'action_digest_unsupported', class: 'permanent',
    })
    expect(daemon.reads).toHaveLength(3)
    expect(daemon.reads[2]?.slice(0, 3)).toEqual([
      'claustrum', 'credential.policy_token',
      { identity: 'github_app:agent', service: 'github', kind: 'add_issue_comment', resource: 'org/r', policy_version: 1,
        action: 'github.issues.read', action_digest: 'fixture-digest' },
    ])
  } finally {
    client.close()
  }
})

test('policyToken passes scope-unavailable reason and missing on and tolerates unknown reason', async () => {
  const daemon = new WatchDaemon()
  const client = await clientWith(daemon)
  const input = { identity: 'github_app:agent', service: 'github', kind: 'add_issue_comment', resource: 'org/r', policyVersion: 1 }
  try {
    const recorded = JSON.parse(readFileSync(new URL('../../../../crates/credentials-module/tests/vectors/policy-token-scope-reason-v1/cases.json', import.meta.url), 'utf8'))
    expect(recorded.cases).toHaveLength(4)
    const seenReasons = new Set<unknown>()
    for (const entry of recorded.cases) {
      daemon.reply = entry.body
      const thrown = await rejectionOf(client.policyToken(input))
      expect(thrown).toBeInstanceOf(ClaustrumCredentialError)
      const error = thrown as ClaustrumCredentialError
      const wire = entry.body.result.error
      expect(error.code).toBe('policy_token_scope_unavailable')
      expect(error.class).toBe('permanent')
      expect(error.reason).toBe(wire.reason)
      expect(error.missing).toEqual(wire.missing)
      seenReasons.add(wire.reason)
    }
    expect(seenReasons).toEqual(new Set(['permission_not_granted', 'repository_not_accessible', undefined]))

    for (const [extra, reason, missing] of [
      [{ reason: 'future_reason', missing: ['contents:write'] }, 'future_reason', ['contents:write']],
      [{ reason: 'permission_not_granted', missing: 'actions:write' }, 'permission_not_granted', undefined],
      [{ reason: 7, missing: [1] }, undefined, undefined],
    ] as const) {
      daemon.reply = { result: { error: { code: 'policy_token_scope_unavailable', class: 'permanent', mode: 'grants', ...extra } } }
      const error = await rejectionOf(client.policyToken(input)) as ClaustrumCredentialError
      expect(error).toBeInstanceOf(ClaustrumCredentialError)
      expect(error.code).toBe('policy_token_scope_unavailable')
      expect(error.reason).toBe(reason)
      expect(error.missing).toEqual(missing)
    }
  } finally {
    client.close()
  }
})

test('watch stand-in rejects op and extra read-envelope keys', async () => {
  for (const body of [
    { op: 'auth.watch_scoped', params: {} },
    { method: 'auth.watch_scoped', op: 'auth.watch_scoped', params: {} },
    { method: 'auth.watch_scoped', params: {}, extra: true },
    { method: 1, params: {} },
  ]) {
    const daemon = new WatchDaemon(); daemon.scripts = [{ notices: [] }]
    expect(await rejectionOf(daemon.subscribe({}, body, () => {}).closed)).toMatchObject({ code: 'invalid_request' })
  }
})

test('watch decodes the producer notices exactly', () => {
  expect(samples.length).toBe(2)
  expect(samples.map((sample) => decodeScopedWatchNotice(new TextEncoder().encode(sample)))).toEqual([
    { epoch: '00000000000000000000000000000000', keys: 'gWYprQh+NPmmtg2ZrKBrOv9X/F9BYAiK+6rtaHR2xxA=', kind: 'changed', seq: 1, view: 'pf/Fal9AN1rorkT9C4smf/u0/IwNjZ1zzSA2eUrf6Mk=' },
    { epoch: '00000000000000000000000000000000', keys: 'gWYprQh+NPmmtg2ZrKBrOv9X/F9BYAiK+6rtaHR2xxA=', kind: 'changed', seq: 2, view: 'lHmJJxQNmWVksjL1q6FNwnDPNRHhl6De1FVMU5y3i2s=' },
  ])
})

test('watch malformed notices reject with a typed error and cancel', async () => {
  const missing = notice() as Record<string, unknown>; delete missing.keys
  for (const value of [null, [], missing, { ...notice(), extra: true }, { ...notice(), kind: 'other' },
    { ...notice(), epoch: '' }, { ...notice(), epoch: 1 }, ...[0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, '1'].map((seq) => ({ ...notice(), seq })),
    { ...notice(), view: null }, { ...notice(), keys: 1 }]) {
    const daemon = new WatchDaemon(); daemon.scripts = [{ notices: [encode(value)], hold: true }]
    const watch = (await clientWith(daemon)).watchScoped(() => { throw new Error('must not deliver') })
    expect(await rejectionOf(watch.closed)).toMatchObject({ name: 'ScopedWatchError', code: 'invalid_notice' })
    expect(daemon.cancels).toBe(1)
    expect(daemon.reads).toHaveLength(0)
  }
  expect(() => decodeScopedWatchNotice(new Uint8Array([255]))).toThrow(ScopedWatchError)
  expect(() => decodeScopedWatchNotice(new TextEncoder().encode('{'))).toThrow(ScopedWatchError)
})

test('watch forwards sequence gaps and new epochs without hiding changes and reports ended', async () => {
  const daemon = new WatchDaemon()
  daemon.scripts = [{ notices: [encode(notice()), encode(notice(3)), encode(notice(1, 'epoch-b'))] }]
  const received: ScopedWatchNotice[] = []
  const watch = (await clientWith(daemon)).watchScoped((value) => received.push(value), { enrollmentToken: 'token' })
  expect(await watch.closed).toEqual({ kind: 'ended' })
  expect(received).toEqual([notice(), notice(3), notice(1, 'epoch-b')])
  expect(daemon.requests).toEqual([{ method: 'auth.watch_scoped', params: { enrollment_token: 'token' } }])
  expect(daemon.opens[0]![2]).toEqual({ consumerIdentity: null })
  expect(daemon.reads).toHaveLength(0)
  expect(daemon.opens).toHaveLength(1)
})

test('watch immediate refusal confirms listScoped once and never reopens', async () => {
  const daemon = new WatchDaemon(); daemon.reply = refusal; daemon.scripts = [{ notices: [] }]
  const outcome = await (await clientWith(daemon)).watchScoped(() => {}, { enrollmentToken: 'token' }).closed
  expect(outcome).toMatchObject({ kind: 'refused', error: { code: 'not_found', class: 'permanent' } })
  expect(daemon.reads).toHaveLength(1)
  expect(daemon.reads[0]!.slice(0, 3)).toEqual(['claustrum', 'credential.list_scoped', { enrollment_token: 'token' }])
  expect(daemon.opens).toHaveLength(1)
})

test('watch confirms with the enrollment it was opened with after the caller changed its options', async () => {
  const daemon = new WatchDaemon(); daemon.scripts = [{ notices: [] }]
  const options = { enrollmentToken: 'first' }
  const watch = (await clientWith(daemon)).watchScoped(() => {}, options)
  options.enrollmentToken = 'second'
  expect(await watch.closed).toEqual({ kind: 'not_accepting' })
  expect(daemon.requests).toEqual([{ method: 'auth.watch_scoped', params: { enrollment_token: 'first' } }])
  expect(daemon.reads.map((read) => read[2])).toEqual([{ enrollment_token: 'first' }])
})

test('watch reads an enrollment token from a class getter once and uses it for both requests', async () => {
  const daemon = new WatchDaemon(); daemon.scripts = [{ notices: [] }]
  class Options {
    token = 'first'
    reads = 0
    get enrollmentToken(): string { this.reads++; return this.token }
  }
  const options = new Options()
  const watch = (await clientWith(daemon)).watchScoped(() => {}, options)
  options.token = 'second'
  expect(await watch.closed).toEqual({ kind: 'not_accepting' })
  expect(options.reads).toBe(1)
  expect(daemon.requests).toEqual([{ method: 'auth.watch_scoped', params: { enrollment_token: 'first' } }])
  expect(daemon.reads.map((read) => read[2])).toEqual([{ enrollment_token: 'first' }])
})

test('watch mid-stream revocation is terminal after the caller reopens once', async () => {
  const daemon = new WatchDaemon(); daemon.reply = refusal
  daemon.scripts = [{ notices: [encode(notice())] }, { notices: [] }]
  const client = await clientWith(daemon)
  const first = await client.watchScoped(() => {}).closed
  expect(first).toEqual({ kind: 'ended' })
  const final = first.kind === 'ended' ? await client.watchScoped(() => {}).closed : first
  expect(final).toMatchObject({ kind: 'refused', error: { code: 'not_found' } })
  expect(daemon.opens).toHaveLength(2)
  expect(daemon.reads).toHaveLength(1)
})

/** A caller's loop: opens one watch per script for as long as `scopedWatchNext` says so. */
async function follow(daemon: WatchDaemon) {
  const client = await clientWith(daemon)
  const outcomes: ScopedWatchOutcome[] = []
  let notices = 0, pauses = 0, stopped = false
  try {
    while (daemon.scripts.length > 0 && !stopped) {
      const outcome = await client.watchScoped(() => { notices++ }).closed
      outcomes.push(outcome)
      const next = scopedWatchNext(outcome)
      if (next === 'reopen_after_pause') pauses++
      else if (next !== 'reopen' && next !== 'reconnect') stopped = true
    }
  } finally { client.close() }
  return { outcomes, seen: { opened: daemon.requests.length, notices, pauses, stopped, listReads: daemon.reads.length } }
}

test('watch opens again after a passing refusal, from the final reply or the confirming list', async () => {
  const daemon = new WatchDaemon()
  daemon.scripts = [{ notices: [], reply: pending }, { notices: [] }, { notices: [encode(notice())] }]
  daemon.replies = [pending]
  const { outcomes, seen } = await follow(daemon)
  expect(seen).toEqual({ opened: 3, notices: 1, pauses: 2, stopped: false, listReads: 1 })
  const refused = { kind: 'refused', error: { code: 'grant_revocations_pending', class: 'transient' } }
  expect(outcomes).toMatchObject([refused, refused, { kind: 'ended' }])
})

test('watch opens nothing again after a final refusal that follows a notice', async () => {
  const daemon = new WatchDaemon()
  daemon.scripts = [{ notices: [encode(notice())], reply: refusal }, { notices: [encode(notice())] }]
  const { outcomes, seen } = await follow(daemon)
  expect(seen).toEqual({ opened: 1, notices: 1, pauses: 0, stopped: true, listReads: 0 })
  expect(outcomes).toMatchObject([{ kind: 'refused', error: { code: 'not_found', class: 'permanent' } }])
})

test('watch opens again after a vault without room, which answers the list', async () => {
  const daemon = new WatchDaemon()
  daemon.scripts = [{ notices: [], reply: refusal }, { notices: [encode(notice())] }]
  const { outcomes, seen } = await follow(daemon)
  expect(seen).toEqual({ opened: 2, notices: 1, pauses: 1, stopped: false, listReads: 1 })
  expect(outcomes).toEqual([{ kind: 'not_accepting' }, { kind: 'ended' }])
})

// Neither a refusal that can be judged nor a listing. `crates/claustrum-client/src/watch/tests.rs`
// has the same list: both clients must give the same advice for the same bytes.
const UNREADABLE_ENDINGS = [
  'not json',
  '',
  'null',
  '{"result":{"ok":true}}',
  '{"result":{"error":null}}',
  '{"result":{"error":{"class":"transient"}}}',
  '{"result":{"error":{"code":"not_found"}}}',
  '{"result":{"error":{"code":"grant_revocations_pending","class":"future"}}}',
]

test('watch stops with an error on a final reply or a confirming list that cannot be read', async () => {
  for (const bytes of UNREADABLE_ENDINGS) {
    for (const [script, rawList, listReads] of [
      [{ notices: [], rawReply: bytes }, undefined, 0],
      [{ notices: [encode(notice())], rawReply: bytes }, undefined, 0],
      [{ notices: [] }, bytes, 1],
    ] as [Script, string | undefined, number][]) {
      const daemon = new WatchDaemon(); daemon.scripts = [script]; daemon.rawList = rawList
      const error = await rejectionOf((await clientWith(daemon)).watchScoped(() => {}).closed)
      expect({ bytes, error }).toMatchObject({ bytes, error: { name: 'ScopedWatchError', code: 'invalid_response' } })
      expect(daemon.reads).toHaveLength(listReads)
      expect(daemon.opens).toHaveLength(1)
    }
  }
})

// Readable refusals with the code and class that the vault could send, whether one is confirmed
// with a list before the first notice, and what follows. The class alone decides, also where the
// code sounds final. `crates/claustrum-client/src/watch/tests.rs` has the same list.
const JUDGED_REFUSALS = [
  ['not_found', 'permanent', true, 'stop'],
  ['not_found', 'transient', true, 'reopen_after_pause'],
  ['auth_required', 'auth_required', false, 'stop'],
  ['auth_required', 'permanent', false, 'stop'],
  ['auth_required', 'transient', false, 'reopen_after_pause'],
  ['grant_revocations_pending', 'transient', false, 'reopen_after_pause'],
  ['grant_revocations_pending', 'permanent', false, 'stop'],
  ['any_code', 'context_overflow', false, 'stop'],
] as const

test('the class that the vault sent decides what follows a refused watch', async () => {
  for (const [code, errorClass, confirmed, next] of JUDGED_REFUSALS) {
    const refused = { result: { error: { code, class: errorClass } } }
    for (const [script, listReads] of [
      [{ notices: [], reply: refused }, confirmed ? 1 : 0],
      [{ notices: [encode(notice())], reply: refused }, 0],
      [{ notices: [] }, 1],
    ] as [Script, number][]) {
      const daemon = new WatchDaemon(); daemon.scripts = [script]; daemon.reply = refused
      const outcome = await (await clientWith(daemon)).watchScoped(() => {}).closed
      expect(outcome).toMatchObject({ kind: 'refused', error: { code, class: errorClass } })
      expect({ code, errorClass, next: scopedWatchNext(outcome) }).toEqual({ code, errorClass, next })
      expect(daemon.reads).toHaveLength(listReads)
    }
  }
})

test('watch calls a confirming list that fails without an answer a lost connection', async () => {
  const daemon = new WatchDaemon(); daemon.scripts = [{ notices: [] }]
  const failure = new SubcCallError('outcome_unknown', 'no answer', 'deadline_exceeded_no_drop_observed')
  daemon.call = async (...args) => { daemon.reads.push(args); throw failure }
  const outcome = await (await clientWith(daemon)).watchScoped(() => {}).closed
  expect(outcome).toEqual({ kind: 'transport_lost', error: failure })
  expect(scopedWatchNext(outcome)).toBe('reconnect')
  expect(daemon.reads).toHaveLength(1)
})

test('scopedWatchNext judges a refusal by its class and names every other ending', () => {
  const refused = (errorClass: ClaustrumCredentialError['class']): ScopedWatchOutcome =>
    ({ kind: 'refused', error: new ClaustrumCredentialError('any_code', errorClass, 'retry') })
  expect(([refused('transient'), refused('permanent'), refused('auth_required'), refused('context_overflow'),
    { kind: 'ended' }, { kind: 'not_accepting' }, { kind: 'transport_lost', error: null },
    { kind: 'unsupported' }, { kind: 'stopped' }] as ScopedWatchOutcome[]).map(scopedWatchNext)).toEqual([
    'reopen_after_pause', 'stop', 'stop', 'stop', 'reopen', 'reopen_after_pause', 'reconnect', 'poll', 'stop'])
})

test('watch draining zero-notice close reports not_accepting after one successful list', async () => {
  const daemon = new WatchDaemon(); daemon.scripts = [{ notices: [] }]
  expect(await (await clientWith(daemon)).watchScoped(() => {}).closed).toEqual({ kind: 'not_accepting' })
  expect(daemon.reads).toHaveLength(1)
  expect(daemon.opens).toHaveLength(1)
})

test('watch route_closed reports transport loss without reconnecting', async () => {
  const daemon = new WatchDaemon()
  daemon.scripts = [{ notices: [encode(notice())], failure: { kind: 'error', code: 'route_closed', message: 'lost route' } }]
  expect(await (await clientWith(daemon)).watchScoped(() => {}).closed).toMatchObject({ kind: 'transport_lost', error: { code: 'route_closed' } })
  expect(daemon.opens).toHaveLength(1)
  expect(daemon.reads).toHaveLength(0)
})

test('watch route_dead reports the same transport loss as an error end', async () => {
  const daemon = new WatchDaemon()
  const failure = { code: 'stale_route_epoch', message: 'route epoch expired', detail: { reason: 'stale' } }
  const client = await clientWith(daemon)
  try {
    for (const kind of ['error', 'route_dead'] as const) {
      daemon.scripts.push({ notices: [encode(notice())], failure: { kind, ...failure } })
      expect(await client.watchScoped(() => {}).closed).toMatchObject({ kind: 'transport_lost', error: failure })
    }
    expect(daemon.opens).toHaveLength(2)
    expect(daemon.reads).toHaveLength(0)
  } finally {
    client.close()
  }
})

test('watch unknown_method reports unsupported for polling fallback', async () => {
  const daemon = new WatchDaemon()
  daemon.scripts = [{ notices: [], failure: { kind: 'error', code: 'unknown_method', message: 'old vault' } }]
  expect(await (await clientWith(daemon)).watchScoped(() => {}).closed).toEqual({ kind: 'unsupported' })
  expect(daemon.reads).toHaveLength(0)
})

test('watch stop is idempotent and callback failure is typed', async () => {
  const daemon = new WatchDaemon(); daemon.scripts = [{ notices: [], hold: true }, { notices: [encode(notice())], hold: true }]
  const client = await clientWith(daemon)
  const watch = client.watchScoped(() => {})
  await Promise.resolve(); watch.stop(); watch.stop()
  expect(await watch.closed).toEqual({ kind: 'stopped' })
  const broken = client.watchScoped(() => { throw new Error('callback') })
  expect(await rejectionOf(broken.closed)).toMatchObject({ code: 'callback_failed' })
  expect(daemon.cancels).toBe(2)
})
