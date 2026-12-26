import { afterEach, describe, expect, spyOn, test } from 'bun:test'
import { createHash } from 'node:crypto'
import { chmod, mkdir, mkdtemp, realpath, rm, symlink, writeFile } from 'node:fs/promises'
import { createServer } from 'node:net'
import { promises as fs, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { PROTOCOL_VERSION, SubcCallError, SubcError } from '@cortexkit/subc-client'
import {
  ClaustrumClient,
  ClaustrumCredentialError,
  detectClaustrumConnection,
  getDefaultClaustrumConnectionPath,
} from '../index'

import { userConnectionToken } from '../detect'
import { rejectionOf } from './settle'

test('non-Unix user token sanitizes Unicode by code point and follows environment order', () => {
  expect(userConnectionToken(null, { USER: 'aé😀-b_', USERNAME: 'ignored' })).toBe('a__-b_')
  expect(userConnectionToken(null, { USER: '', USERNAME: 'name', HOME: 'ignored' })).toBe('name')
  expect(userConnectionToken(null, { HOME: 'home', USERPROFILE: 'ignored' })).toBe('home')
  expect(userConnectionToken(null, { USERPROFILE: 'profile' })).toBe('profile')
  expect(userConnectionToken(null, {})).toBe('unknown')
  expect(userConnectionToken(() => 42, { USER: 'ignored' })).toBe('42')
})

type Call = {
  moduleId: string
  method: string
  params: unknown
  options: Record<string, unknown>
}

class FakeDaemon {
  readonly calls: Call[] = []
  closed = false

  constructor(
    readonly responses: unknown[] = [],
    readonly failure?: Error,
  ) {}

  async call(
    moduleId: string,
    method: string,
    params: unknown,
    options: Record<string, unknown>,
  ): Promise<unknown> {
    this.calls.push({ moduleId, method, params, options })
    if (this.failure) throw this.failure
    return this.responses.shift() ?? { result: {} }
  }

  close(): void {
    this.closed = true
  }
}

/** Answers every read until the connection is lost. */
class LosableDaemon extends FakeDaemon {
  constructor(public lost = false) {
    super()
  }

  override async call(...call: Parameters<FakeDaemon['call']>): Promise<unknown> {
    const reply = await super.call(...call)
    if (this.lost) throw terminal('module_timeout')
    return call[1] === 'credential.get' ? { result: { payload: [111, 107], record_version: 1 } } : reply
  }
}

type WatchSends = 'a notice' | 'a final reply' | 'only a confirming list'

/** Holds a watch as well. On it the vault sends what `watchSends` says, and `notify` one more notice. */
class WatchedDaemon extends LosableDaemon {
  notify: () => void = () => { throw new Error('no watch is open') }

  constructor(readonly watchSends: WatchSends) {
    super()
  }

  override async call(...call: Parameters<FakeDaemon['call']>): Promise<unknown> {
    const reply = await super.call(...call)
    return call[1] === 'credential.list_scoped' ? { result: { credentials: [], view: 'view' } } : reply
  }

  async routeOpen(): Promise<unknown> { return { channel: 1, epoch: 1 } }
  async closeRoute(): Promise<void> {}

  subscribe(_route: unknown, _body: unknown, onEvent: (bytes: Uint8Array) => void): unknown {
    const encode = (value: unknown) => new TextEncoder().encode(JSON.stringify(value))
    this.notify = () => onEvent(encode({ kind: 'changed', epoch: 'epoch', seq: 1, view: 'view', keys: 'keys' }))
    if (this.watchSends === 'a notice') {
      queueMicrotask(this.notify)
      const held = new Promise<never>(() => {})
      return { closed: held, ended: held, unsubscribe: () => {} }
    }
    const refusal = { result: { error: { code: 'auth_required', class: 'auth_required' } } }
    const end = this.watchSends === 'a final reply'
      ? { kind: 'response', body: encode(refusal) } : { kind: 'stream_end' }
    return { closed: Promise.resolve(), ended: Promise.resolve(end), unsubscribe: () => {} }
  }
}

/** Loses the first connection under a call that is sent only once, and waits for the new one. */
async function replaceInBackground(client: ClaustrumClient, daemons: WatchedDaemon[]): Promise<void> {
  daemons[0]!.lost = true
  expect(await rejectionOf(client.reportUsageScoped({ credentialId: 'key', reading: {} })))
    .toMatchObject({ code: 'module_timeout' })
  // The fake connects within a few microtasks. The bound only keeps a broken client from hanging.
  for (let turns = 0; turns < 100 && !daemons[0]!.closed; turns++) await Promise.resolve()
  expect(daemons[0]!.closed).toBe(true)
  expect(daemons).toHaveLength(2)
}

const tempDirs: string[] = []
const originalSubcConnection = process.env.SUBC_CONNECTION_FILE
const originalConnection = process.env.CLAUSTRUM_SUBC_CONNECTION
const originalModuleId = process.env.SUBC_MODULE_ID
const originalLaunchNonce = process.env.SUBC_LAUNCH_NONCE
const originalXdgRuntime = process.env.XDG_RUNTIME_DIR
const originalHome = process.env.HOME
const originalTmpdir = process.env.TMPDIR
// WINDOWS READS TEMP/TMP, NOT TMPDIR. `os.tmpdir()` consults TMPDIR on POSIX and
// TEMP/TMP on Windows, so a fixture that sets only TMPDIR redirects the temp tier on
// macOS and Linux and silently does NOT redirect it on Windows -- where discovery then
// scans the runner's REAL temp directory instead of the fixture. That is precisely how
// master went red on a suite that is green on two of three platforms.
const originalTemp = process.env.TEMP
const originalTmp = process.env.TMP

/// Point every temp-dir variable the platform might read at `dir`, so a discovery
/// fixture redirects on all three platforms rather than two.
function setTempDir(dir: string): void {
  process.env.TMPDIR = dir
  process.env.TEMP = dir
  process.env.TMP = dir
}

async function tempPath(name: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'claustrum-client-'))
  tempDirs.push(dir)
  return join(dir, name)
}

function terminal(code: string): SubcCallError {
  return new SubcCallError('terminal', `terminal ${code}`, code)
}

afterEach(async () => {
  if (originalSubcConnection === undefined) delete process.env.SUBC_CONNECTION_FILE
  else process.env.SUBC_CONNECTION_FILE = originalSubcConnection
  if (originalConnection === undefined) delete process.env.CLAUSTRUM_SUBC_CONNECTION
  else process.env.CLAUSTRUM_SUBC_CONNECTION = originalConnection
  if (originalModuleId === undefined) delete process.env.SUBC_MODULE_ID
  else process.env.SUBC_MODULE_ID = originalModuleId
  if (originalLaunchNonce === undefined) delete process.env.SUBC_LAUNCH_NONCE
  else process.env.SUBC_LAUNCH_NONCE = originalLaunchNonce
  if (originalXdgRuntime === undefined) delete process.env.XDG_RUNTIME_DIR
  else process.env.XDG_RUNTIME_DIR = originalXdgRuntime
  if (originalHome === undefined) delete process.env.HOME
  else process.env.HOME = originalHome
  if (originalTmpdir === undefined) delete process.env.TMPDIR
  else process.env.TMPDIR = originalTmpdir
  if (originalTemp === undefined) delete process.env.TEMP
  else process.env.TEMP = originalTemp
  if (originalTmp === undefined) delete process.env.TMP
  else process.env.TMP = originalTmp
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })))
})

describe('ClaustrumClient', () => {
  test('enrollPropose sends display_name only when displayName is given', async () => {
    const daemon = new FakeDaemon(Array.from({ length: 4 }, () => ({ result: { request_id: 'request-id' } })))
    const client = await ClaustrumClient.connect({ connector: async () => daemon as never })
    try {
      const input = { name: 'consumer', requestSecretHash: 'a'.repeat(64) }
      await client.enrollPropose(input)
      await client.enrollPropose({ ...input, displayName: undefined })
      await client.enrollPropose({ ...input, displayName: 'Claude sign-in for Pi' })
      await client.enrollPropose({ ...input, displayName: '' })
      const legacy = { proposed_name: 'consumer', request_secret_hash: 'a'.repeat(64) }
      expect(daemon.calls.map(call => call.params)).toEqual([
        legacy, legacy,
        { ...legacy, display_name: 'Claude sign-in for Pi' },
        { ...legacy, display_name: '' },
      ])
    } finally { client.close() }
  })

  test('an older vault refusing display_name surfaces invalid_params without retry', async () => {
    const daemon = new FakeDaemon([{ result: { error: { code: 'invalid_params', class: 'permanent' } } }])
    const client = await ClaustrumClient.connect({ connector: async () => daemon as never })
    try {
      expect(await rejectionOf(client.enrollPropose({ name: 'consumer', requestSecretHash: 'a'.repeat(64), displayName: 'Pi' })))
        .toMatchObject({ code: 'invalid_params', class: 'permanent' })
      expect(daemon.calls).toHaveLength(1)
    } finally { client.close() }
  })

  test('enrollPropose sends requested_grants only when requestedGrants is given', async () => {
    const daemon = new FakeDaemon(Array.from({ length: 3 }, () => ({ result: { request_id: 'request-id' } })))
    const client = await ClaustrumClient.connect({ connector: async () => daemon as never })
    try {
      const input = { name: 'consumer', requestSecretHash: 'a'.repeat(64) }
      const requestedGrants = [
        { selector: { category: 'llm-provider' }, operation: 'read' as const },
        { selector: { exact: 'apikey:zai' }, operation: 'list' as const },
      ]
      await client.enrollPropose(input)
      await client.enrollPropose({ ...input, requestedGrants: undefined })
      await client.enrollPropose({ ...input, requestedGrants, displayName: 'Pi' })
      const legacy = { proposed_name: 'consumer', request_secret_hash: 'a'.repeat(64) }
      expect(daemon.calls.map(call => call.params)).toEqual([
        legacy, legacy, { ...legacy, display_name: 'Pi', requested_grants: requestedGrants },
      ])
    } finally { client.close() }
  })

  test('an older vault refusing requested_grants surfaces invalid_params without retry', async () => {
    const daemon = new FakeDaemon([{ result: { error: { code: 'invalid_params', class: 'permanent' } } }])
    const client = await ClaustrumClient.connect({ connector: async () => daemon as never })
    try {
      expect(await rejectionOf(client.enrollPropose({
        name: 'consumer', requestSecretHash: 'a'.repeat(64),
        requestedGrants: [{ selector: { category: 'llm-provider' }, operation: 'read' }],
      }))).toMatchObject({ code: 'invalid_params', class: 'permanent' })
      expect(daemon.calls).toHaveLength(1)
    } finally { client.close() }
  })

  test('SUBC_CONNECTION_FILE is exclusive even when missing', async () => {
    const runtimeFile = await tempPath('subc-connection.json')
    await writeFile(runtimeFile, '{}')
    process.env.XDG_RUNTIME_DIR = dirname(runtimeFile)
    process.env.CLAUSTRUM_SUBC_CONNECTION = runtimeFile
    const named = join(dirname(runtimeFile), 'missing.json')
    process.env.SUBC_CONNECTION_FILE = named
    expect(getDefaultClaustrumConnectionPath()).toBe(named)
    expect(await detectClaustrumConnection()).toEqual({ status: 'absent', path: named })
    expect(await detectClaustrumConnection(runtimeFile)).toMatchObject({ path: runtimeFile })
  })

  test.skipIf(typeof process.getuid !== 'function')('exact per-user temp file takes precedence over ambiguous glob', async () => {
    const other = await tempPath('subc-other.connection.json')
    const exact = join(dirname(other), `subc-${process.getuid!()}.connection.json`)
    await writeFile(other, '{}')
    await writeFile(exact, '{}')
    delete process.env.SUBC_CONNECTION_FILE
    delete process.env.XDG_RUNTIME_DIR
    process.env.HOME = join(dirname(other), 'missing-home')
    setTempDir(dirname(other))
    expect(getDefaultClaustrumConnectionPath()).toBe(exact)
  })

  test('late failure from replaced client retries without reconnect backoff', async () => {
    const late = Promise.withResolvers<unknown>()
    let calls = 0
    const first = { call: () => ++calls === 1 ? Promise.reject(terminal('module_timeout')) : late.promise, close: () => {} }
    const second = new FakeDaemon([
      { result: { payload: [111, 107], record_version: 1 } },
      { result: { payload: [111, 107], record_version: 1 } },
    ])
    let connects = 0
    const client = await ClaustrumClient.connect({ connector: async () => (++connects === 1 ? first : second) as never })
    try {
      const a = client.getCredential('a')
      const b = client.getCredential('b')
      await a
      late.reject(terminal('module_timeout'))
      expect(await b).toMatchObject({ material: 'ok' })
      expect(connects).toBe(2)
      expect(second.calls).toHaveLength(2)
    } finally { client.close() }
  })

  test('a connection lost again right after a working reconnect is repaired at once', async () => {
    const now = spyOn(Date, 'now').mockReturnValue(1_000_000)
    const daemons: LosableDaemon[] = []
    const client = await ClaustrumClient.connect({
      connector: async () => {
        daemons.push(new LosableDaemon())
        return daemons.at(-1)! as never
      },
    })
    try {
      daemons[0]!.lost = true
      expect(await client.getCredential('a')).toMatchObject({ material: 'ok' })
      expect(daemons).toHaveLength(2)

      // The clock hasn't moved. Two reads notice the second loss and share one reconnect.
      daemons[1]!.lost = true
      const reads = await Promise.all([client.getCredential('a'), client.getCredential('b')])
      expect(reads).toMatchObject([{ material: 'ok' }, { material: 'ok' }])
      expect(daemons).toHaveLength(3)

      // A call that may be sent only once notices the third loss. It isn't sent again.
      daemons[2]!.lost = true
      expect(await rejectionOf(client.reportUsageScoped({ credentialId: 'key', reading: {} })))
        .toMatchObject({ code: 'module_timeout' })
      expect(await client.getCredential('a')).toMatchObject({ material: 'ok' })
      expect(daemons).toHaveLength(4)
      const usage = daemons.flatMap(({ calls }) => calls).filter(({ method }) => method === 'usage.report_scoped')
      expect(usage).toHaveLength(1)
    } finally {
      client.close()
      now.mockRestore()
    }
  })

  for (const sends of ['a notice', 'a final reply', 'only a confirming list'] as const) {
    test(`a new connection that carried ${sends} of a watch is repaired at once when it is lost`, async () => {
      const now = spyOn(Date, 'now').mockReturnValue(1_000_000)
      const daemons: WatchedDaemon[] = []
      const client = await ClaustrumClient.connect({
        connector: async () => {
          daemons.push(new WatchedDaemon(sends))
          return daemons.at(-1)! as never
        },
      })
      try {
        await replaceInBackground(client, daemons)
        const noticed = Promise.withResolvers<string>()
        const watch = client.watchScoped(() => noticed.resolve('notice'))
        const seen = await Promise.race([noticed.promise, watch.closed.then(({ kind }) => kind)])
        expect(seen).toBe({ 'a notice': 'notice', 'a final reply': 'refused', 'only a confirming list': 'not_accepting' }[sends])
        // The confirming list is a single read on the watch's own connection.
        expect(daemons[1]!.calls.map(({ method }) => method))
          .toEqual(sends === 'only a confirming list' ? ['credential.list_scoped'] : [])

        // The clock hasn't moved, so only the watch can have ended the pause.
        daemons[1]!.lost = true
        expect(await client.getCredential('a')).toMatchObject({ material: 'ok' })
        expect(daemons).toHaveLength(3)
      } finally {
        client.close()
        now.mockRestore()
      }
    })
  }

  test('a late notice from a replaced connection does not end the pause of the new one', async () => {
    const now = spyOn(Date, 'now').mockReturnValue(1_000_000)
    const daemons: WatchedDaemon[] = []
    const client = await ClaustrumClient.connect({
      connector: async () => {
        daemons.push(new WatchedDaemon('a notice'))
        return daemons.at(-1)! as never
      },
    })
    try {
      const first = Promise.withResolvers<void>()
      let notices = 0
      client.watchScoped(() => { notices++; first.resolve() })
      await first.promise
      await replaceInBackground(client, daemons)
      daemons[0]!.notify()
      expect(notices).toBe(2)

      daemons[1]!.lost = true
      expect(await rejectionOf(client.getCredential('a'))).toMatchObject({ code: 'module_timeout' })
      expect(daemons).toHaveLength(2)
    } finally {
      client.close()
      now.mockRestore()
    }
  })

  for (const outage of ['refuses the connection', 'connects but never answers'] as const) {
    test(`reconnects are spaced out while the service ${outage}`, async () => {
      let time = 1_000_000
      const now = spyOn(Date, 'now').mockImplementation(() => time)
      const dials: number[] = []
      const daemons = [new LosableDaemon(true)]
      let back = false
      const client = await ClaustrumClient.connect({
        connector: async () => {
          if (dials.push(time - 1_000_000) === 1) return daemons[0]! as never
          if (!back && outage === 'refuses the connection') throw new Error('refused')
          daemons.push(new LosableDaemon(!back))
          return daemons.at(-1)! as never
        },
      })
      try {
        for (; time < 1_190_000; time += 500) {
          expect(await rejectionOf(client.getCredential('a'))).toMatchObject({ code: 'module_timeout' })
        }
        // After the first connect: at once, then pauses of 1, 2, 4, 8, 16, 32, 60 and 60 seconds.
        expect(dials.slice(1)).toEqual([0, 1_000, 3_000, 7_000, 15_000, 31_000, 63_000, 123_000, 183_000])

        back = true
        time = 1_243_000
        expect(await client.getCredential('a')).toMatchObject({ material: 'ok' })
        daemons.at(-1)!.lost = true
        expect(await client.getCredential('a')).toMatchObject({ material: 'ok' })
        expect(dials.slice(-2)).toEqual([243_000, 243_000])
      } finally {
        client.close()
        now.mockRestore()
      }
    })
  }

  test('enrollRotate rejects non-integer and negative generations', async () => {
    for (const generation of [1.5, -3, NaN, Infinity]) {
      const client = await ClaustrumClient.connect({ connector: async () => new FakeDaemon([{ result: { token: 'token', token_generation: generation } }]) as never })
      try { expect(await rejectionOf(client.enrollRotate({ token: 'old', expectedTokenGeneration: 1 }))).toMatchObject({ code: 'invalid_response' }) } finally { client.close() }
    }
    for (const generation of [0, 1]) {
      const client = await ClaustrumClient.connect({ connector: async () => new FakeDaemon([{ result: { token: 'token', token_generation: generation } }]) as never })
      try { expect(await client.enrollRotate({ token: 'old', expectedTokenGeneration: 1 })).toEqual({ token: 'token', tokenGeneration: generation }) } finally { client.close() }
    }
  })

  test('default connection path honours CLAUSTRUM_SUBC_CONNECTION then the subc default', async () => {
    const configured = '/tmp/configured-subc-connection.json'
    const configuredCalls: string[] = []
    process.env.CLAUSTRUM_SUBC_CONNECTION = configured
    const configuredClient = await ClaustrumClient.connect({
      connector: async ({ connectionFile }) => {
        configuredCalls.push(connectionFile)
        return new FakeDaemon() as never
      },
    })
    configuredClient.close()

    delete process.env.CLAUSTRUM_SUBC_CONNECTION
    const defaultCalls: string[] = []
    const defaultClient = await ClaustrumClient.connect({
      connector: async ({ connectionFile }) => {
        defaultCalls.push(connectionFile)
        return new FakeDaemon() as never
      },
    })
    defaultClient.close()

    expect(configuredCalls).toEqual([configured])
    expect(defaultCalls).toEqual([getDefaultClaustrumConnectionPath()])
  })

  test('detection is inert for absent and malformed files', async () => {
    const absentPath = await tempPath('absent.json')
    const malformedPath = await tempPath('malformed.json')
    let connections = 0
    const daemon = createServer(() => {
      connections += 1
    })
    await new Promise<void>((resolve, reject) => {
      daemon.once('error', reject)
      daemon.listen(0, '127.0.0.1', () => resolve())
    })
    const address = daemon.address()
    if (!address || typeof address === 'string') throw new Error('fake daemon has no TCP address')
    await writeFile(malformedPath, JSON.stringify({
      schema: 'wrong',
      wire_version: 1,
      endpoints: [{ host: '127.0.0.1', port: address.port }],
    }))

    expect(await detectClaustrumConnection(absentPath)).toEqual({
      status: 'absent',
      path: absentPath,
    })
    expect(await detectClaustrumConnection(malformedPath)).toMatchObject({
      status: 'malformed',
      path: malformedPath,
    })
    expect(connections).toBe(0)
    await new Promise<void>((resolve) => daemon.close(() => resolve()))
  })

  test('accepts a legacy connection file that omits the additive wire version', async () => {
    const path = await tempPath('legacy-connection.json')
    await writeFile(path, JSON.stringify({
      schema: 1,
      endpoints: [{ host: '127.0.0.1', port: 8765 }],
      key: Array.from({ length: 32 }, () => 1),
      daemon_id: Array.from({ length: 16 }, () => 2),
      pid: 1,
      daemon_ver: 'legacy',
    }))
    await chmod(path, 0o600)

    expect(await detectClaustrumConnection(path)).toMatchObject({
      status: 'available',
      schema: 1,
      endpoints: [{ host: '127.0.0.1', port: 8765 }],
    })
  })

  test('reports the endpoints and wire version from a single file generation', async () => {
    const path = await tempPath('generation-connection.json')
    const generation = {
      schema: 1,
      wire_version: PROTOCOL_VERSION,
      endpoints: [{ host: '127.0.0.1', port: 8765 }],
      key: Array.from({ length: 32 }, () => 1),
      daemon_id: Array.from({ length: 16 }, () => 2),
      pid: 1,
      daemon_ver: 'test',
    }
    await writeFile(path, JSON.stringify(generation))
    await chmod(path, 0o600)
    const open = fs.open
    const opens = spyOn(fs, 'open').mockImplementation(async (...args: Parameters<typeof fs.open>) => {
      const handle = await open(...args)
      if (args[0] !== path) return handle
      const readFile = handle.readFile.bind(handle)
      Object.defineProperty(handle, 'readFile', {
        value: async (options: { encoding: 'utf8' }) => {
          const value = await readFile(options)
          await writeFile(path, JSON.stringify({ ...generation, wire_version: PROTOCOL_VERSION + 1 }))
          return value
        },
      })
      return handle
    })
    try {
      expect(await detectClaustrumConnection(path)).toMatchObject({
        status: 'available', schema: generation.schema,
        endpoints: generation.endpoints, wireVersion: PROTOCOL_VERSION,
      })
    } finally {
      opens.mockRestore()
    }
  })

  test('never echoes connection-file key material from a JSON parse failure', async () => {
    const path = await tempPath('secret-parse.json')
    const key = 'k'.repeat(40)
    await writeFile(path, `{"key": ${key}}`)

    const result = await detectClaustrumConnection(path)

    expect(result).toEqual(expect.objectContaining({ status: 'malformed', reason: 'connection file could not be read or validated' }))
    expect(JSON.stringify(result)).not.toContain(key)
  })

  test('default discovery mirrors the daemon order: XDG_RUNTIME_DIR, then production home, then temp glob', async () => {
    // Daemon writes `subc-<token>.connection.json` where token derives from a uid-probe
    // (unix), a sanitized USER/USERNAME/HOME/USERPROFILE, or `'unknown'`. On macOS where
    // XDG_RUNTIME_DIR is unset the daemon falls into the sanitized-user branch, so its
    // filename does NOT match the client's `subc-${uid}.connection.json` literal.
    const tempRoot = await mkdtemp(join(tmpdir(), 'claustrum-discover-'))
    tempDirs.push(tempRoot)

    const homeDir = join(tempRoot, 'home')
    const fixtureTmp = join(tempRoot, 'tmp')
    await mkdir(homeDir, { recursive: true })
    await mkdir(fixtureTmp, { recursive: true })

    const token = `rediscovery-${Date.now()}-${process.pid}`
    const daemonFile = join(fixtureTmp, `subc-${token}.connection.json`)
    await writeFile(daemonFile, JSON.stringify({
      schema: 1,
      wire_version: PROTOCOL_VERSION,
      endpoints: [{ host: '127.0.0.1', port: 8765 }],
      key: Array.from({ length: 32 }, () => 1),
      daemon_id: Array.from({ length: 16 }, () => 2),
      pid: 1,
      daemon_ver: 'test',
    }))
    await chmod(daemonFile, 0o600)
    delete process.env.XDG_RUNTIME_DIR
    process.env.HOME = homeDir
    setTempDir(fixtureTmp)

    try {
      expect(getDefaultClaustrumConnectionPath()).toBe(daemonFile)
    } finally {
      await rm(daemonFile, { force: true })
    }
  })

  test('default discovery uses process.env.HOME exactly for the home tier, not userInfo().homedir', async () => {
    // P1: the Rust `discover_subc_connection_file` resolves the home tier from
    // `non_empty_env("HOME")` directly — no `getpwuid`-style fallback. The client must
    // mirror this byte-for-byte: when HOME contains a trailing space and points to a
    // fixture dir holding a production connection file, the client returns that file
    // rather than the trimmed path or the real user's
    // ~/.local/share/cortexkit/run/subc-connection.json. Without the mirror, an
    // override is silently ignored and a daemon started under the test fixture is
    // unreachable, leaving vault-backed requests dead.
    const tempRoot = await mkdtemp(join(tmpdir(), 'claustrum-home-override-'))
    tempDirs.push(tempRoot)
    const homeDir = join(tempRoot, 'home ')
    await mkdir(homeDir, { recursive: true })
    const fixtureTmp = join(tempRoot, 'tmp')
    await mkdir(fixtureTmp, { recursive: true })
    const runDir = join(homeDir, '.local', 'share', 'cortexkit', 'run')
    await mkdir(runDir, { recursive: true })
    const fixtureFile = join(runDir, 'subc-connection.json')
    await writeFile(fixtureFile, JSON.stringify({
      schema: 1,
      wire_version: PROTOCOL_VERSION,
      endpoints: [{ host: '127.0.0.1', port: 8765 }],
      key: Array.from({ length: 32 }, () => 3),
      daemon_id: Array.from({ length: 16 }, () => 4),
      pid: 3,
      daemon_ver: 'home-override',
    }))
    await chmod(fixtureFile, 0o600)

    delete process.env.XDG_RUNTIME_DIR
    process.env.HOME = homeDir
    setTempDir(fixtureTmp)

    try {
      expect(getDefaultClaustrumConnectionPath()).toBe(fixtureFile)
    } finally {
      await rm(fixtureFile, { force: true })
    }
  })

  test('default discovery refuses ambiguity when multiple connection files share the temp dir', async () => {
    const tempRoot = await mkdtemp(join(tmpdir(), 'claustrum-ambiguous-'))
    tempDirs.push(tempRoot)
    const fixtureTmp = join(tempRoot, 'tmp')
    await mkdir(fixtureTmp, { recursive: true })
    const a = join(fixtureTmp, `subc-ambiguous-a-${process.pid}-${Date.now()}.connection.json`)
    const b = join(fixtureTmp, `subc-ambiguous-b-${process.pid}-${Date.now()}.connection.json`)
    await writeFile(a, '{"schema":1}')
    await writeFile(b, '{"schema":1}')

    delete process.env.XDG_RUNTIME_DIR
    const homeDir = join(tempRoot, 'home')
    await mkdir(homeDir, { recursive: true })
    process.env.HOME = homeDir
    setTempDir(fixtureTmp)

    try {
      const path = getDefaultClaustrumConnectionPath()
      expect([a, b]).not.toContain(path)
    } finally {
      await rm(a, { force: true })
      await rm(b, { force: true })
    }
  })

  test('detection reports the connection file wire_version when it matches the client build', async () => {
    const path = await tempPath('wire-version.json')
    await writeFile(path, JSON.stringify({
      schema: 1,
      wire_version: PROTOCOL_VERSION,
      endpoints: [{ host: '127.0.0.1', port: 8765 }],
      key: Array.from({ length: 32 }, () => 1),
      daemon_id: Array.from({ length: 16 }, () => 2),
      pid: 1,
      daemon_ver: 'mod',
    }))
    await chmod(path, 0o600)

    const result = await detectClaustrumConnection(path)
    expect(result).toMatchObject({ status: 'available', wireVersion: PROTOCOL_VERSION })
  })

  test('identity scrubs inherited SUBC_MODULE_ID and SUBC_LAUNCH_NONCE then hashes the store path', async () => {
    // The symlink fixture requires `SeCreateSymbolicLinkPrivilege` on Windows
    // and is not part of the platform support contract. The Windows subset in
    // ci.yml still runs `bun test packages/client`; a one-line skip keeps the
    // leg honest without gating the test off the windows arm at the file level.
    if (process.platform === 'win32') {
      console.warn('SKIP identity/symlink: symlink() on Windows requires SeCreateSymbolicLinkPrivilege; not part of platform support contract')
      return
    }
    process.env.SUBC_MODULE_ID = 'inherited-module'
    process.env.SUBC_LAUNCH_NONCE = 'inherited-nonce'
    const storagePath = await tempPath('store.db')
    const linkedStoragePath = join(dirname(storagePath), 'store-link.db')
    await writeFile(storagePath, '')
    await symlink(storagePath, linkedStoragePath)
    const daemon = new FakeDaemon([
      { result: { payload: [111, 107], record_version: 7 } },
    ])
    const client = await ClaustrumClient.connect({
      storagePath: linkedStoragePath,
      connector: async () => daemon as never,
    })

    await client.getCredential('credential-handle')

    const expectedFingerprint = createHash('sha256')
      .update(await realpath(linkedStoragePath))
      .digest('hex')
    expect(daemon.calls[0]?.options.consumerIdentity).toBeNull()
    expect(daemon.calls[0]?.options.identity).toStrictEqual({
      harness: 'opencode',
      session: `store-${expectedFingerprint}`,
    })
    client.close()
  })

  test('configured connection path is threaded to the transport', async () => {
    const connectionFile = '/tmp/explicit-subc-connection.json'
    const calls: string[] = []
    const client = await ClaustrumClient.connect({
      connectionFile,
      connector: async ({ connectionFile: received }) => {
        calls.push(received)
        return new FakeDaemon() as never
      },
    })

    expect(calls).toEqual([connectionFile])
    client.close()
  })

  test('concurrent reads share one reconnect after terminal route failure', async () => {
    const first = new FakeDaemon([], terminal('module_timeout'))
    const second = new FakeDaemon([
      { result: { payload: [111, 107], record_version: 9 } },
      { result: { payload: [111, 107], record_version: 9 } },
    ])
    let connects = 0
    const client = await ClaustrumClient.connect({
      connector: async () => (++connects === 1 ? first : second) as never,
    })

    expect(await
      Promise.all([client.getCredential('a'), client.getCredential('b')]),
    ).toHaveLength(2)
    expect(connects).toBe(2)
    expect(first.closed).toBe(true)
    client.close()
  })

  test('does not reconnect on a route refusal that says the target will not return', async () => {
    let connects = 0
    const refusal = new SubcError('target unavailable', 'target_unavailable', { expected_back: false })
    const failure = new SubcCallError('terminal', refusal.message, refusal.code, refusal)
    const client = await ClaustrumClient.connect({
      connector: async () => {
        connects += 1
        return new FakeDaemon([], failure) as never
      },
    })
    try {
      expect(await rejectionOf(client.getCredential('a'))).toMatchObject({
        code: 'target_unavailable', class: 'permanent', action: 'gone',
      })
      expect(connects).toBe(1)
    } finally {
      client.close()
    }
  })

  test('does not resend usage after losing the acknowledgement', async () => {
    let connects = 0
    const lost = new FakeDaemon([], terminal('module_timeout'))
    const recovered = new FakeDaemon([{ result: { accepted: true } }])
    const client = await ClaustrumClient.connect({
      connector: async () => (++connects === 1 ? lost : recovered) as never,
    })
    try {
      expect(await rejectionOf(client.reportUsageScoped({ credentialId: 'key', reading: {} })))
        .toMatchObject({ code: 'module_timeout' })
      expect(lost.calls).toHaveLength(1)
      expect(recovered.calls).toHaveLength(0)
    } finally {
      client.close()
    }
  })

  test('decodes nested error classes and maps them to actions', async () => {
    const cases = [
      ['not_found', 'permanent', 'gone'],
      ['needs_login', 'auth_required', 'reauth'],
      ['temporary', 'transient', 'retry'],
      ['too_large', 'context_overflow', 'reduce_and_retry'],
    ] as const
    for (const [code, errorClass, action] of cases) {
      const client = await ClaustrumClient.connect({
        connector: async () =>
          new FakeDaemon([{ result: { error: { class: errorClass, code } } }]) as never,
      })
      expect(await rejectionOf(client.getCredential('credential-handle'))).toMatchObject({
        code,
        class: errorClass,
        action,
      })
      client.close()
    }
  })

  test('treats an envelope that omits code as malformed and falls back to transient', async () => {
    // The wire contract in read_surface.rs says BOTH `class` and `code` are always
    // present. A frame missing `code` is therefore malformed; treating its `class`
    // as authoritative lets a malicious or broken peer drive a "gone" action (the
    // mapping of `permanent`) by sending a half-formed error. The cut-line rule
    // (Anthropic: unknown or absent class → transient) is the safer fallback: a
    // malformed envelope is treated as transient and retried.
    const client = await ClaustrumClient.connect({
      connector: async () =>
        new FakeDaemon([
          { result: { error: { class: 'permanent' } } },
        ]) as never,
    })

    expect(await rejectionOf(client.getCredential('credential-handle'))).toMatchObject({
      code: 'invalid_response',
      class: 'transient',
      action: 'retry',
    })
    client.close()
  })

  test('bounds an UNKNOWN error class to transient and logs only the class name', async () => {
    const logs: string[] = []
    const client = await ClaustrumClient.connect({
      logger: (errorClass) => logs.push(errorClass),
      connector: async () =>
        new FakeDaemon([
          { result: { error: { class: 'future_class', code: 'future_code' } } },
        ]) as never,
    })

    expect(await rejectionOf(client.getCredential('private-handle'))).toMatchObject({
      code: 'future_code',
      class: 'transient',
      action: 'retry',
    })
    expect(logs).toEqual(['future_class'])
    client.close()
  })

  test('decodes served identity metadata without leaking raw payload outside material', async () => {
    const rawPayload = [115, 101, 99, 114, 101, 116]
    const client = await ClaustrumClient.connect({
      connector: async () => new FakeDaemon([{
        result: {
          payload: rawPayload,
          expires_at_ms: 1_000,
          record_version: 63,
          credential_id: 'operator-label',
          project_id: 'project-123',
          account_id: 'account-456',
          email: 'person@example.com',
          org_name: 'Example Organization',
        },
      }]) as never,
    })

    const credential = await client.getCredential('h_1')

    expect(credential).toEqual({
      material: 'secret',
      expiresAtMs: 1_000,
      recordVersion: 63,
      credentialId: 'operator-label',
      projectId: 'project-123',
      accountId: 'account-456',
      email: 'person@example.com',
      orgName: 'Example Organization',
    })
    expect(Object.entries(credential).filter(([key]) => key !== 'material').map(([, value]) => value)).not.toContainEqual(rawPayload)
    client.close()
  })

  test('accepts absent served identity metadata as undefined', async () => {
    const client = await ClaustrumClient.connect({
      connector: async () => new FakeDaemon([{
        result: { payload: [111, 107], expires_at_ms: 1_000, record_version: 63 },
      }]) as never,
    })

    expect(await client.getCredential('h_1')).toEqual({
      material: 'ok',
      expiresAtMs: 1_000,
      recordVersion: 63,
      credentialId: undefined,
      projectId: undefined,
      accountId: undefined,
      email: undefined,
      orgName: undefined,
    })
    client.close()
  })

  test('rejects non-string served identity metadata', async () => {
    const fields = ['credential_id', 'project_id', 'account_id', 'email', 'org_name'] as const
    for (const field of fields) {
      const client = await ClaustrumClient.connect({
        connector: async () => new FakeDaemon([{
          result: {
            payload: [111, 107],
            expires_at_ms: 1_000,
            record_version: 63,
            [field]: 42,
          },
        }]) as never,
      })

      expect(await rejectionOf(client.getCredential('h_1'))).toMatchObject({ code: 'invalid_response' })
      client.close()
    }
  })

  test('emits exact get, status, and report request shapes to the fake daemon', async () => {
    const daemon = new FakeDaemon([
      { result: { payload: [111, 107], expires_at_ms: 1_000, record_version: 63 } },
      { result: { ready: true, last_error_code: null, lease_held: true, record_version: 63 } },
      { result: { accepted: true } },
    ])
    const client = await ClaustrumClient.connect({ connector: async () => daemon as never })

    await client.getCredential('h_1', 42_000)
    await client.statusCredential('h_1')
    await client.reportAuthFailure({
      handle: 'h_1',
      providerStatus: 401,
      recordVersion: 63,
      reporterSource: 'relay_message_parse',
    })

    expect(daemon.calls.map(({ moduleId, method, params }) => ({ moduleId, method, params }))).toEqual([
      {
        moduleId: 'claustrum',
        method: 'credential.get',
        params: { handle: 'h_1', min_ttl_ms: 42_000, force_refresh: false },
      },
      {
        moduleId: 'claustrum',
        method: 'credential.status',
        params: { handle: 'h_1' },
      },
      {
        moduleId: 'claustrum',
        method: 'credential.report_auth_failure',
        params: {
          handle: 'h_1',
          provider_status: 401,
          record_version: 63,
          reporter_source: 'relay_message_parse',
        },
      },
    ])
    client.close()
  })

  /**
   * Enrollment refusals, fed byte-for-byte from the producer-owned fixture. The vault sends
   * them as ordinary responses carrying `result.error.{code, class}`; the client must turn
   * each into a credential error with that code and class, and must send the call exactly
   * once. A refusal that looked like a broken connection would make the client reconnect
   * and re-send, then report the refusal as retryable -- which is how a consumer polling an
   * expired request ended up polling forever.
   */
  test('surfaces every fixture enrollment refusal as its code and class with one send', async () => {
    const fixture = JSON.parse(
      readFileSync(
        join(
          import.meta.dir,
          '../../../../crates/credentials-module/tests/fixtures/enrollment_wire_contract.json',
        ),
        'utf8',
      ),
    ) as { refusals: { op: string; transport_status: string; body: string }[] }
    expect(fixture.refusals).toHaveLength(9)

    const token = 'ab'.repeat(32)
    const calls: Record<string, (client: ClaustrumClient) => Promise<unknown>> = {
      'auth.enroll_propose': (client) =>
        client.enrollPropose({ name: 'consumer', requestSecretHash: '0'.repeat(64) }),
      'auth.enroll_poll': (client) =>
        client.enrollPoll({ requestId: 'request-id', requestSecret: token }),
      'auth.enroll_rotate': (client) =>
        client.enrollRotate({ token, expectedTokenGeneration: 1 }),
    }

    for (const row of fixture.refusals) {
      expect(row.transport_status).toBe('response')
      const body = JSON.parse(row.body) as { result: { error: { code: string; class: string } } }
      // The final fixture row is named "auth.enroll_rotate and scoped operations"; its
      // first word is the enrollment op to call, which is how every row is keyed here.
      const method = row.op.split(' ')[0]
      const invoke = calls[method]
      if (invoke === undefined) throw new Error(`no enrollment call for fixture op ${row.op}`)

      const daemon = new FakeDaemon([body])
      let connects = 0
      const client = await ClaustrumClient.connect({
        connector: async () => {
          connects += 1
          return daemon as never
        },
      })

      const outcome = await invoke(client).then(
        () => undefined,
        (error: unknown) => error,
      )
      expect(outcome).toBeInstanceOf(ClaustrumCredentialError)
      expect(outcome).toMatchObject({
        code: body.result.error.code,
        class: body.result.error.class,
      })
      expect(daemon.calls.map((call) => call.method)).toEqual([method])
      expect(connects).toBe(1)
      client.close()
    }
  })

  test('rejects a report response that does not explicitly acknowledge acceptance', async () => {
    const client = await ClaustrumClient.connect({
      connector: async () => new FakeDaemon([{ result: { accepted: false } }]) as never,
    })

    expect(await rejectionOf(client.reportAuthFailure({
      handle: 'h_1',
      providerStatus: 401,
      recordVersion: 63,
      reporterSource: 'direct',
    }))).toMatchObject({ code: 'invalid_response' })
    client.close()
  })
})
