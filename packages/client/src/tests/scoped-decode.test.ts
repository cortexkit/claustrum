import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { ClaustrumClient, decodeScopedInventory } from '../wire.js'
import { throwerOf } from './settle'

/**
 * THE DECODERS I RULED WERE MINE, DRIVEN WITH REAL PAYLOADS.
 *
 * I told a consumer seat that Claustrum owns the security-sensitive wire decoders so two
 * independent implementations cannot drift -- then shipped six methods whose decoders had
 * ZERO tests. `scoped.test.ts` pins request SHAPES against the producer fixture and never
 * drives a decoder, so it would pass against a decoder that returned nothing at all.
 *
 * Every negative arm here is the fail-closed property: a decoder that shrugs at a
 * malformed field hands its caller a plausible object built from garbage, and the caller
 * has no way to tell that from a real answer.
 */

interface Call {
  method: string
  params: unknown
}

class FakeDaemon {
  readonly calls: Call[] = []
  closed = false

  constructor(readonly responses: unknown[] = []) {}

  async call(_moduleId: string, method: string, params: unknown): Promise<unknown> {
    this.calls.push({ method, params })
    return this.responses.shift() ?? { result: {} }
  }

  close(): void {
    this.closed = true
  }
}

async function clientWith(responses: unknown[]): Promise<{ client: ClaustrumClient; daemon: FakeDaemon }> {
  const daemon = new FakeDaemon(responses)
  const client = await ClaustrumClient.connect({
    storagePath: '/project/root/store.db',
    connector: async () => daemon as never,
  })
  return { client, daemon }
}

const ROW = {
  id: 'oauth:anthropic',
  categories: ['llm-provider'],
  type: 'subscription',
  serves: ['anthropic'],
  provider_ids: [],
  refresh_adapter: 'anthropic',
  state: 'active',
  record_version: 232,
  operations: ['read'],
  created_at_ms: 1_750_000_000_000,
}

const CONDITION_SURFACES = JSON.parse(readFileSync(join(
  import.meta.dir, '../../../../crates/credentials-module/tests/fixtures/login-conditions-v1/surfaces.json',
), 'utf8')) as Record<string, { result: { credentials: Record<string, unknown>[]; view: string } }>

test('scoped login condition producer rows decode alongside the plan tier and disappear when absent', () => {
  const decode = (sample: string) => decodeScopedInventory(CONDITION_SURFACES[sample], () => {}).rows[0]!
  const condition = { reason: 'provider_verification_required', sinceMs: 7 }
  expect(decode('listing_condition').condition).toEqual(condition)
  expect(decode('listing_condition_with_plan_tier')).toMatchObject({ condition, planTierSinceMs: 11 })
  expect(decode('listing_unconditioned')).not.toHaveProperty('condition')
  expect(decode('listing_sign_only')).not.toHaveProperty('condition')
})

function decodeWithCondition(condition: unknown) {
  const { result } = CONDITION_SURFACES.listing_condition
  return decodeScopedInventory({ result: {
    ...result, credentials: [{ ...result.credentials[0], condition }],
  } }, () => {})
}

test('scoped login conditions accept an unknown reason and both safe since_ms endpoints', () => {
  const reason = 'future_provider_condition'
  for (const sinceMs of [0, 2 ** 53 - 1]) {
    expect(decodeWithCondition({ reason, since_ms: sinceMs }).rows[0]?.condition).toEqual({ reason, sinceMs })
  }
})

test('scoped login conditions refuse malformed fields and out-of-range since_ms', () => {
  const reason = 'provider_verification_required'
  const rejected = { rows: [], undecodableRows: ['oauth:antigravity:condition-fixture: invalid_response'] }
  for (const since_ms of [-1, 2 ** 53, 0.5, '7', undefined]) {
    expect(decodeWithCondition({ reason, since_ms })).toMatchObject(rejected)
  }
  for (const condition of [null, [], { reason: 5, since_ms: 7 }]) {
    expect(decodeWithCondition(condition)).toMatchObject(rejected)
  }
})

describe('list_scoped decoding', () => {
  test('a covered row survives the round trip with its adapter intact', async () => {
    const { client, daemon } = await clientWith([{ result: { credentials: [ROW], grants: 1, view: 'v1-digest' } }])
    const { rows, view } = await client.listScoped('t'.repeat(64))

    expect(rows).toHaveLength(1)
    expect(rows[0]!.id).toBe('oauth:anthropic')
    // The field the whole adapter change exists for: `serves` says which model vendors
    // are reachable, the adapter says which protocol the credential speaks, and only the
    // second answers "may I send this to Anthropic's own endpoints".
    expect(rows[0]!.refreshAdapter).toBe('anthropic')
    expect(rows[0]!.recordVersion).toBe(232)
    expect(daemon.calls[0]!.method).toBe('credential.list_scoped')
  })

  test('a static credential decodes with no adapter rather than an invented one', async () => {
    const { client } = await clientWith([
      { result: { credentials: [{ ...ROW, id: 'apikey:openrouter', refresh_adapter: undefined }], grants: 1, view: 'v1-digest' } },
    ])
    const { rows } = await client.listScoped()

    // apikey:openrouter SERVES Anthropic models and speaks no refresh protocol. Absent is
    // the honest answer, and a consumer selecting on the adapter must not match it.
    expect(rows[0]!.refreshAdapter).toBeUndefined()
  })

  /**
   * THE ARM THAT MATTERS. An empty list is a LEGITIMATE answer for a caller whose grants
   * cover nothing, so it must decode cleanly rather than throw -- but it must also be
   * distinguishable from a shape the decoder failed to understand, which is the next test.
   */
  test('an empty inventory is an answer, not a failure', async () => {
    const { client } = await clientWith([{ result: { credentials: [], grants: 0, view: 'v1-empty' } }])
    expect((await client.listScoped('t'.repeat(64))).rows).toEqual([])
  })

  test('a row missing its id is refused rather than decoded into a nameless entry', async () => {
    const { id: _dropped, ...withoutId } = ROW
    const { client } = await clientWith([{ result: { credentials: [withoutId], grants: 1, view: 'v1' } }])
    // A nameless row would be routed against by SOMETHING -- whichever field the consumer
    // happened to trust -- so failing closed is the only safe outcome.
    expect(await client.listScoped()).toMatchObject({ rows: [], undecodableRows: ['row 0: invalid_response'] })
  })

  test('a non-integer record_version is refused, because it is a comparison cursor', async () => {
    const { client } = await clientWith([
      { result: { credentials: [{ ...ROW, record_version: 'twelve' }], grants: 1, view: 'v1' } },
    ])
    // A version that decodes to NaN compares false against everything, so a consumer's
    // "has this changed" check would answer no forever.
    expect(await client.listScoped()).toMatchObject({ rows: [], undecodableRows: ['oauth:anthropic: invalid_record_version'] })
  })

  test('a categories array holding a non-string is refused, not silently coerced', async () => {
    const { client } = await clientWith([
      { result: { credentials: [{ ...ROW, categories: ['llm-provider', 7] }], grants: 1, view: 'v1' } },
    ])
    expect(await client.listScoped()).toMatchObject({ rows: [], undecodableRows: ['oauth:anthropic: invalid_response'] })
  })
})

describe('the cursor and the rotate fence, both missing from 0.2.0', () => {
  /**
   * THE CURSOR MUST SURVIVE THE DECODER. 0.2.0 returned a bare array and dropped `view`,
   * which leaves a consumer unable to tell "nothing changed" from "I never asked" -- so it
   * reconciles on every poll or not at all. Reported by the anthropic-auth seat before
   * they built on it.
   */
  test('listScoped returns the view alongside the rows', async () => {
    const { client } = await clientWith([
      { result: { credentials: [ROW], grants: 1, view: 'digest-abc' } },
    ])
    const inventory = await client.listScoped('t'.repeat(64))
    expect(inventory.view).toBe('digest-abc')
    expect(inventory.rows).toHaveLength(1)
  })

  test('a reply with no view is refused rather than decoded into an absent cursor', async () => {
    const { client } = await clientWith([{ result: { credentials: [ROW], grants: 1 } }])
    // An undefined cursor compares unequal to everything, so a consumer would reconcile
    // forever and read it as churn in the vault.
    expect(await throwerOf(client.listScoped())).toThrow()
  })

  /**
   * THE ROTATE FENCE IS REQUIRED BY THE PRODUCER. `EnrollRotateParams` takes
   * `expected_token_generation` as a NON-OPTIONAL u64, so 0.2.0's `{ token }` could not
   * decode at all -- every rotation would have failed on a live vault, and nothing in the
   * client suite drove that method.
   */
  test('enrollRotate sends the generation fence the vault requires', async () => {
    const { client, daemon } = await clientWith([
      { result: { token: 'b'.repeat(64), token_generation: 2 } },
    ])
    const rotated = await client.enrollRotate({ token: 'a'.repeat(64), expectedTokenGeneration: 1 })

    expect(rotated.tokenGeneration).toBe(2)
    const sent = daemon.calls[0]!.params as Record<string, unknown>
    expect(sent.expected_token_generation).toBe(1)
    expect(Object.keys(sent).sort()).toEqual(['expected_token_generation', 'token'])
  })
})

describe('enrollment poll decoding', () => {
  test('pending is a normal outcome and carries no token', async () => {
    const { client } = await clientWith([{ result: { status: 'pending' } }])
    expect(await client.enrollPoll({ requestId: 'r', requestSecret: 's' })).toEqual({ status: 'pending' })
  })

  test('approved yields the token exactly once, with its generation', async () => {
    const { client } = await clientWith([
      { result: { status: 'approved', name: 'consumer', token: 'a'.repeat(64), token_generation: 1 } },
    ])
    expect(await client.enrollPoll({ requestId: 'r', requestSecret: 's' })).toEqual({
      status: 'approved',
      name: 'consumer',
      token: 'a'.repeat(64),
      tokenGeneration: 1,
    })
  })

  /**
   * AN APPROVED OUTCOME WITH NO TOKEN MUST THROW, NOT RETURN `undefined`.
   *
   * This is the arm a permissive decoder fails: returning `{status:'approved', token:
   * undefined}` would have the consumer persist an empty token, write it to a 0600 file,
   * and discover the problem on its first spend -- long after the ceremony that could
   * have been retried.
   */
  test('an approved outcome missing its token is refused', async () => {
    const { client } = await clientWith([
      { result: { status: 'approved', name: 'consumer', token_generation: 1 } },
    ])
    expect(await throwerOf(client.enrollPoll({ requestId: 'r', requestSecret: 's' }))).toThrow()
  })

  test('an unrecognised status is refused rather than treated as pending', async () => {
    const { client } = await clientWith([{ result: { status: 'thinking-about-it' } }])
    // Treating an unknown status as pending would make a consumer poll forever against a
    // vault that had already answered.
    expect(await throwerOf(client.enrollPoll({ requestId: 'r', requestSecret: 's' }))).toThrow()
  })
})

type Json = Record<string, unknown>

const LIST_SCOPED_MEMBERS = JSON.parse(readFileSync(join(
  import.meta.dir, '../../../../crates/credentials-module/tests/fixtures/list_scoped_members.json',
), 'utf8')) as { result: Json; typescript: { shown: string[]; left_out_because: Record<string, string> } }

/** The paths of every member under `value`, as the shared member list names them. */
function memberPaths(value: unknown, path = ''): string[] {
  const nested = Array.isArray(value) ? value[0] : value
  if (typeof nested !== 'object' || nested === null) return [path]
  const parent = Array.isArray(value) ? `${path}[]` : path
  return Object.entries(nested).flatMap(([name, member]) =>
    memberPaths(member, parent === '' ? name : `${parent}.${name}`))
}

/** Where the value that `path` names is kept. `[]` stands for the first entry of a list. */
function locate(root: unknown, path: string): { parent: Json; name: string } {
  const steps = path.replaceAll('[]', '.0').split('.')
  const name = steps.pop()!
  const parent = steps.reduce((value, step) => value[step] as Json, root as Json)
  return { parent, name }
}

function withValue<T>(root: T, path: string, value: unknown): T {
  const copy = structuredClone(root)
  const { parent, name } = locate(copy, path)
  expect(Object.hasOwn(parent, name)).toBe(true)
  parent[name] = value
  return copy
}

function withoutMember(root: Json, path: string): Json {
  const copy = structuredClone(root)
  const { parent, name } = locate(copy, path)
  expect(Object.hasOwn(parent, name)).toBe(true)
  delete parent[name]
  return copy
}

/** The public name of a wire member: `credentials[].plan_tier` is `rows[].planTier`. */
function publicPath(path: string): string {
  if (path === 'credentials[].type') return 'rows[].credentialType'
  return path.replace(/^credentials/, 'rows').replace(/_([a-z])/g, (_, letter: string) => letter.toUpperCase())
}

/** Members for which the client accepts only certain values, or where the spelling matters. */
const OTHER_VALUES: Record<string, string> = {
  'credentials[].auth_method': 'apikey',
  'credentials[].plan_tier': 'pro_200',
  'credentials[].plan_tier_source': 'detected',
  'credentials[].charge_basis': 'subscription_included',
  'credentials[].charge_basis_source': 'plan',
  'credentials[].charge_allowance.amount': '2500.00',
  'credentials[].same_key': 'fedcba9876543210fedcba9876543210',
}

function otherValue(path: string, value: unknown): unknown {
  if (typeof value === 'number') return value + 1
  if (typeof value === 'boolean') return !value
  return OTHER_VALUES[path] ?? (Array.isArray(value) ? ['another-value'] : 'another-value')
}

// A watch wakes its reader when one of these members changes. A member that this client
// drops must say so, or the reader finds nothing changed and cannot learn why.
test('every list_scoped member is shown with its value, or left out with a reason', () => {
  const { result, typescript } = LIST_SCOPED_MEMBERS
  const decode = (reply: Json) => decodeScopedInventory({ result: reply }, () => {})
  const whole = decode(result)
  expect(whole.rows).toHaveLength(1)

  const paths = memberPaths(result)
  // Each member must be in exactly one list for this client in list_scoped_members.json:
  // `shown`, or `left_out_because` with a reason.
  const leftOut = Object.entries(typescript.left_out_because)
  expect(leftOut.filter(([, reason]) => reason === '')).toEqual([])
  expect([...typescript.shown, ...leftOut.map(([path]) => path)].sort()).toEqual([...paths].sort())
  // Without a shown member the reply must decode to something else or be refused, or this
  // client made its value up. A member that is left out must not be missed.
  const missed = paths.filter((path) => {
    try { return !Bun.deepEquals(decode(withoutMember(result, path)), whole) } catch { return true }
  })
  expect(missed.sort()).toEqual([...typescript.shown].sort())
  // The lists must tell the truth: another valid value of a shown member appears in its
  // public field and changes nothing else. One of a member that is left out changes nothing.
  for (const path of paths) {
    const { parent, name } = locate(result, path)
    const other = otherValue(path, parent[name])
    const changed = decode(withValue(result, path, other))
    if (typescript.shown.includes(path)) {
      const shown = locate(whole, publicPath(path))
      expect(shown.parent[shown.name]).toEqual(parent[name])
      expect(changed).toEqual(withValue(whole, publicPath(path), other))
    } else {
      expect(changed).toEqual(whole)
    }
  }
})

test('list_scoped same_key is optional and accepts only lowercase hex', () => {
  const { result } = LIST_SCOPED_MEMBERS
  const decode = (reply: Json) => decodeScopedInventory({ result: reply }, () => {})
  const old = withoutMember(result, 'credentials[].same_key')
  expect(decode(result).rows[0]!.sameKey).toBe('89abcdef0123456789abcdef01234567')
  expect(Object.hasOwn(decode(old).rows[0]!, 'sameKey')).toBe(false)
  const credentials = old.credentials as Json[]
  for (const bad of [null, 123, '89ABCDEF0123456789ABCDEF01234567',
    '89abcdef0123456789abcdef0123456g', '89abcdef0123456789abcdef0123456',
    '89abcdef0123456789abcdef01234567\n']) {
    const listing = decode({ ...old, credentials: [...credentials, {
      ...credentials[0], id: 'oauth:unreadable', same_key: bad,
    }] })
    expect(listing.rows).toEqual(decode(old).rows)
    expect(listing.undecodableRows).toEqual(['oauth:unreadable: invalid_response'])
  }
})

describe('the monthly allowance of a listed key', () => {
  const samples = JSON.parse(readFileSync(join(
    import.meta.dir, '../../../../crates/credentials-module/tests/fixtures/charge-allowance-v1/scoped.json',
  ), 'utf8')) as { list_scoped_row: Json; watch_changed: { view: string } }
  const list = async (row: Json) => {
    const { client } = await clientWith([{ result: { credentials: [row], view: samples.watch_changed.view } }])
    return client.listScoped()
  }

  test('a recorded row carries the amount and the unit, and an older row carries neither', async () => {
    const { rows } = await list(samples.list_scoped_row)
    expect(rows).toHaveLength(1)
    const { chargeAllowance, ...withoutAllowance } = rows[0]
    expect(chargeAllowance).toEqual({ amount: '1000', unit: 'request' })

    const { charge_allowance: _, ...older } = samples.list_scoped_row
    const legacy = await list(older)
    expect(legacy.rows[0]).not.toHaveProperty('chargeAllowance')
    expect(legacy.rows).toEqual([withoutAllowance])
  })

  test('a malformed allowance costs only its own row', async () => {
    for (const malformed of ['1000', { amount: 1000, unit: 'request' }, { amount: '1000' }]) {
      const inventory = await list({ ...samples.list_scoped_row, charge_allowance: malformed })
      expect(inventory.rows).toEqual([])
      expect(inventory.undecodableRows).toHaveLength(1)
    }
  })
})
