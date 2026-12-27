import {
  isRetryableRouteOpenRefusal,
  SubcCallError,
  SubcClient,
  type BindIdentity,
} from '@cortexkit/subc-client'
import { resolveClaustrumConnectionPath } from './detect.js'
import {
  asCredentialError,
  ClaustrumCredentialError,
  hasCredentialError,
} from './errors.js'
import { storeIdentity } from './identity.js'
import {
  openScopedWatch,
  type ScopedWatch, type ScopedWatchNotice, type ScopedWatchOptions,
} from './watch.js'

const CLAUSTRUM_MODULE_ID = 'claustrum'
/** The pause after the first reconnect that didn't lead to an answer. It doubles each time. */
const FIRST_RECONNECT_PAUSE_MS = 1_000
const MAX_RECONNECT_PAUSE_MS = 60_000

type ClaustrumTransport = Pick<SubcClient, 'call' | 'close' | 'routeOpen' | 'subscribe' | 'closeRoute'>

export type ClaustrumConnector = (options: {
  connectionFile: string
  handshakeTimeoutMs?: number
}) => Promise<SubcClient>

export type ClaustrumClientOptions = {
  connectionFile?: string
  handshakeTimeoutMs?: number
  storagePath?: string
  identity?: BindIdentity
  connector?: ClaustrumConnector
  logger?: (errorClass: string) => void
}

/** How a provider accepts a key in a request header. */
export type AuthDescriptor = {
  readonly header: string
  readonly scheme: AuthScheme
}

/** `key`, `token` and `basic` prefix the stored value as-is. `other` cannot build a header. */
export type AuthScheme = 'bearer' | 'raw' | 'key' | 'token' | 'basic' | { readonly other: string }

/** An observation of a rejected key, not a rule evaluated by the vault. */
export type InvalidKeyEvidence = {
  readonly status: number
  readonly errorCode?: string
  readonly errorCodeField?: string
}

/**
 * Credential material plus optional non-secret identity metadata. Missing wire fields remain
 * `undefined`; a present non-string identity value rejects the response as invalid.
 *
 * An absent identity field means the vault had nothing to assert — NOT that identity failed.
 * Consumers must not collapse absence into mismatch: assert on presence, refuse on a present
 * difference, and serve (log, if it matters) when the field is missing. Absence proves neither
 * the right identity nor the wrong one, so treating it as a failure converts a vault that could
 * not answer into a consumer that cannot serve. The vault records no per-read success (at most
 * the first scoped read per principal), and nothing at all when a consumer declines to serve, so
 * an outage caused that way is visible only to the consumer that caused it.
 */
export type ServedCredential = {
  /** UTF-8 text; use `ServedCredentialBytes` for opaque, potentially non-UTF-8 material. */
  material: string
  recordVersion: number
  expiresAtMs: number | null
  /**
   * Operator-chosen record label for verifying a caller-held binding. It is not a routing key:
   * Account-scoped routing joins `accountId` with `refreshAdapter` from the inventory,
   * never `recordVersion`, which only invalidates cached material.
   */
  credentialId?: string
  /** Non-secret Code Assist project identity, present only for antigravity credentials. */
  projectId?: string
  /**
   * Provider account identity the served token executes under. Account pools join this value with
   * the inventory's `refreshAdapter`, not the material's `recordVersion`, so refreshes do not split
   * one account into new pools. It is neither the operator's credential label nor the bearer handle.
   *
   * BEST-EFFORT, NEVER GUARANTEED, including for JWT providers. The vault parses the claim live
   * from the served access token and falls back to stored login-time identity; both legs can be
   * empty, and the serve path yields nothing rather than fabricating an id. It is absent when the
   * provider has no known claim, the token does not carry one, or no identity was captured at
   * login. Do not gate serving on its presence.
   */
  accountId?: string
  /** Per-person ChatGPT identity; absent means unknown, never "same person". */
  personId?: string
  /** Non-secret account display metadata captured at login. */
  email?: string
  /** Non-secret organization or workspace display metadata captured at login. */
  orgName?: string
  /** Read-time provider metadata; absent on older vaults and non-provider records. */
  auth?: AuthDescriptor
  hosts?: readonly string[]
  invalidKey?: InvalidKeyEvidence
  /** Gateway API root; absent for ordinary credentials and older vaults. */
  baseUrl?: string
  /** Fixed, non-secret gateway headers, including an empty map when none are set. */
  headers?: Readonly<Record<string, string>>
}

/** The same credential metadata with opaque payload bytes, without text conversion. */
export type ServedCredentialBytes = Omit<ServedCredential, 'material'> & {
  material: Uint8Array
}

/**
 * Non-secret health for one handle, read without minting anything.
 *
 * An unresolved handle (unknown or revoked) is an ordinary answer, not an error: it decodes
 * as `ready: false, lastErrorCode: 'not_found'` with `credentialId`, `recordVersion` and
 * `stalePending` all absent. The vault omits them on purpose so a probe learns nothing about
 * what exists and no placeholder value is asserted about a record it never saw.
 */
export type CredentialStatus = {
  ready: boolean
  lastErrorCode: string | null
  leaseHeld: boolean
  /**
   * Operator-chosen record label the handle resolved to, for verifying a binding the caller
   * already holds. Not a routing key. Absent when the handle did not resolve.
   */
  credentialId?: string
  /**
   * The record's change cursor, present only when the handle resolved to a record.
   *
   * Optional, and OMITTED from the object rather than defaulted, because there is no honest
   * default: 0 or -1 would compare as older than every real version, so a poller would read a
   * revoked handle as a change it had yet to see, forever. With the key absent, TypeScript
   * refuses arithmetic or ordering on it until the caller has handled `undefined`, and
   * `'recordVersion' in status` is false. Never replace absence with a number (`?? 0`).
   */
  recordVersion?: number
  stalePending?: boolean
}

export type ClaustrumReporterSource =
  | 'direct'
  | 'relay_status_field'
  | 'relay_message_parse'

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export interface PolicyTokenRequest {
  readonly identity: string
  readonly service: string
  readonly kind: string
  readonly resource: string
  readonly policyVersion: number
  readonly action?: string
  readonly actionDigest?: string
}

export interface PolicyToken {
  readonly token: string
  readonly expiresAtMs: number
  readonly repositories: readonly string[]
  readonly permissions: Readonly<Record<string, string>>
}

function policyResult(response: unknown, log: (errorClass: string) => void): Record<string, unknown> {
  if (hasCredentialError(response) || !isRecord(response) || !isRecord(response.result)) {
    throw asCredentialError(response, 'invalid_response', log)
  }
  return response.result
}

function asRecordVersion(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
    ? value
    : undefined
}

function isOptionalString(value: unknown): value is string | undefined {
  return value === undefined || typeof value === 'string'
}

function isStringArray(value: unknown): value is readonly string[] {
  return Array.isArray(value) && value.every((entry) => typeof entry === 'string')
}

function isStringRecord(value: unknown): value is Readonly<Record<string, string>> {
  return isRecord(value) && Object.values(value).every((entry) => typeof entry === 'string')
}

function isOptionalProviderId(value: unknown): value is string | undefined {
  return value === undefined || (typeof value === 'string' && value.length > 0 &&
    value.length <= 128 && !/[^A-Za-z0-9_.:-]/.test(value))
}

function decodeOptionalAuth(value: unknown): AuthDescriptor | undefined | null {
  if (value === undefined || value === null) return undefined
  if (!isRecord(value) || typeof value.header !== 'string' || typeof value.scheme !== 'string') return null
  const { header, scheme } = value
  switch (scheme) {
    case 'bearer':
    case 'raw':
    case 'key':
    case 'token':
    case 'basic':
      return { header, scheme }
    default:
      return { header, scheme: { other: scheme } }
  }
}

/**
 * Exported for the golden-reply test only; `index.ts` re-exports by name, so this does not
 * widen the published surface.
 */
export function decodeCredential(
  response: unknown,
  logUnknownClass: (errorClass: string) => void,
): ServedCredential {
  const credential = decodeCredentialBytes(response, logUnknownClass)
  let material: string
  try { material = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(credential.material) } catch {
    throw asCredentialError(response, 'invalid_response', logUnknownClass)
  }
  return { ...credential, material }
}

function decodeCredentialBytes(
  response: unknown,
  logUnknownClass: (errorClass: string) => void,
): ServedCredentialBytes {
  if (hasCredentialError(response)) throw asCredentialError(response, 'invalid_response', logUnknownClass)
  const result = isRecord(response) && isRecord(response.result) ? response.result : undefined
  const payload = result?.payload
  if (
    !Array.isArray(payload) ||
    payload.length === 0 ||
    !payload.every((value) => typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= 255)
  ) {
    throw asCredentialError(response, 'invalid_response', logUnknownClass)
  }
  const recordVersion = asRecordVersion(result?.record_version)
  if (recordVersion === undefined) {
    throw asCredentialError(response, 'invalid_record_version', logUnknownClass)
  }
  const rawExpiresAtMs = result?.expires_at_ms
  const expiresAtMs =
    rawExpiresAtMs === undefined || rawExpiresAtMs === null
      ? null
      : typeof rawExpiresAtMs === 'number' && Number.isFinite(rawExpiresAtMs)
        ? rawExpiresAtMs
        : undefined
  if (expiresAtMs === undefined) {
    throw asCredentialError(response, 'invalid_expiry', logUnknownClass)
  }
  const credentialId = result?.credential_id
  const projectId = result?.project_id
  const accountId = result?.account_id
  const personId = result?.person_id
  const email = result?.email
  const orgName = result?.org_name
  const auth = decodeOptionalAuth(result?.auth)
  const hosts = result?.hosts ?? undefined
  const baseUrl = result?.base_url
  const headers = result?.headers
  if (
    !isOptionalString(credentialId) ||
    !isOptionalString(projectId) ||
    !isOptionalString(accountId) ||
    !isOptionalProviderId(personId) ||
    !isOptionalString(email) ||
    !isOptionalString(orgName) ||
    auth === null ||
    (hosts !== undefined && !isStringArray(hosts)) ||
    !isOptionalString(baseUrl) ||
    (headers !== undefined && !isStringRecord(headers))
  ) {
    throw asCredentialError(response, 'invalid_response', logUnknownClass)
  }
  const rawInvalidKey = result?.invalid_key ?? undefined
  let invalidKey: InvalidKeyEvidence | undefined
  if (rawInvalidKey !== undefined) {
    if (!isRecord(rawInvalidKey)) throw asCredentialError(response, 'invalid_response', logUnknownClass)
    const errorCode = rawInvalidKey.error_code ?? undefined
    const errorCodeField = rawInvalidKey.error_code_field ?? undefined
    if (
      typeof rawInvalidKey.status !== 'number' || !Number.isInteger(rawInvalidKey.status) ||
      rawInvalidKey.status < 0 || rawInvalidKey.status > 65535 ||
      !isOptionalString(errorCode) || !isOptionalString(errorCodeField) ||
      (errorCode === undefined) !== (errorCodeField === undefined)
    ) {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    invalidKey = { status: rawInvalidKey.status, errorCode, errorCodeField }
  }
  return {
    material: Uint8Array.from(payload),
    recordVersion,
    expiresAtMs,
    credentialId,
    projectId,
    accountId,
    ...(personId === undefined ? {} : { personId }),
    email,
    orgName,
    auth,
    hosts,
    invalidKey,
    baseUrl,
    headers,
  }
}

/** Exported for the golden-reply test only, like `decodeCredential`. */
export function decodeStatus(
  response: unknown,
  logUnknownClass: (errorClass: string) => void,
): CredentialStatus {
  if (hasCredentialError(response)) throw asCredentialError(response, 'invalid_response', logUnknownClass)
  const result = isRecord(response) && isRecord(response.result) ? response.result : undefined
  // Absent is a valid reply (the handle did not resolve); a PRESENT value that is not a
  // non-negative integer is malformed. The producer omits the key rather than nulling it,
  // so an explicit null is refused too.
  const rawRecordVersion = result?.record_version
  const recordVersion = rawRecordVersion === undefined ? undefined : asRecordVersion(rawRecordVersion)
  const credentialId = result?.credential_id
  if (
    typeof result?.ready !== 'boolean' ||
    (result?.last_error_code !== undefined && result?.last_error_code !== null && typeof result?.last_error_code !== 'string') ||
    typeof result?.lease_held !== 'boolean' ||
    (rawRecordVersion !== undefined && recordVersion === undefined) ||
    !isOptionalString(credentialId) ||
    (result?.stale_pending !== undefined && typeof result.stale_pending !== 'boolean')
  ) {
    throw asCredentialError(response, 'invalid_status', logUnknownClass)
  }
  return {
    ready: result.ready,
    lastErrorCode: result.last_error_code ?? null,
    leaseHeld: result.lease_held,
    ...(credentialId === undefined ? {} : { credentialId }),
    ...(recordVersion === undefined ? {} : { recordVersion }),
    ...(result.stale_pending === undefined ? {} : { stalePending: result.stale_pending }),
  }
}

export class ClaustrumClient {
  #client: ClaustrumTransport
  readonly #connector: ClaustrumConnector
  readonly #connectionFile: string
  readonly #handshakeTimeoutMs?: number
  readonly #identity: BindIdentity
  readonly #logger: (errorClass: string) => void
  #reconnecting: Promise<void> | null = null
  /** Reconnects since the vault was last heard on the current connection. */
  #unprovenReconnects = 0
  #nextReconnectAt = 0
  #closed = false

  private constructor(
    client: ClaustrumTransport,
    connector: ClaustrumConnector,
    connectionFile: string,
    handshakeTimeoutMs: number | undefined,
    identity: BindIdentity,
    logger: (errorClass: string) => void,
  ) {
    this.#client = client
    this.#connector = connector
    this.#connectionFile = connectionFile
    this.#handshakeTimeoutMs = handshakeTimeoutMs
    this.#identity = identity
    this.#logger = logger
  }

  static async connect(options: ClaustrumClientOptions = {}): Promise<ClaustrumClient> {
    const connectionFile = resolveClaustrumConnectionPath(options.connectionFile)
    const connector = options.connector ?? ((connectOptions) => SubcClient.connect(connectOptions))
    const identity = options.identity ?? storeIdentity(options.storagePath ?? process.cwd())
    const client = await connector({
      connectionFile,
      handshakeTimeoutMs: options.handshakeTimeoutMs,
    })
    return new ClaustrumClient(
      client,
      connector,
      connectionFile,
      options.handshakeTimeoutMs,
      identity,
      options.logger ?? ((errorClass) => console.warn(errorClass)),
    )
  }

  /** Fetch UTF-8 text; use `getCredentialBytes` if the payload may contain arbitrary bytes. */
  async getCredential(handle: string, minTtlMs?: number): Promise<ServedCredential> {
    const response = await this.#call('credential.get', {
      handle,
      min_ttl_ms: minTtlMs,
      force_refresh: false,
    })
    return decodeCredential(response, this.#logger)
  }

  /** Fetch opaque payload bytes by bearer handle without UTF-8 decoding. */
  async getCredentialBytes(handle: string, minTtlMs?: number): Promise<ServedCredentialBytes> {
    const response = await this.#call('credential.get', {
      handle,
      min_ttl_ms: minTtlMs,
      force_refresh: false,
    })
    return decodeCredentialBytes(response, this.#logger)
  }

  async statusCredential(handle: string): Promise<CredentialStatus> {
    const response = await this.#call('credential.status', { handle })
    return decodeStatus(response, this.#logger)
  }

  async reportAuthFailure(input: {
    handle: string
    providerStatus: number
    recordVersion: number
    reporterSource: ClaustrumReporterSource
  }): Promise<void> {
    const response = await this.#call('credential.report_auth_failure', {
      handle: input.handle,
      provider_status: input.providerStatus,
      record_version: input.recordVersion,
      reporter_source: input.reporterSource,
    })
    if (hasCredentialError(response)) throw asCredentialError(response, 'invalid_response', this.#logger)
    const result = isRecord(response) && isRecord(response.result) ? response.result : undefined
    if (result?.accepted !== true) throw asCredentialError(response, 'invalid_response', this.#logger)
  }

  /**
   * Enumerate what this caller's grants cover.
   *
   * `params` is `{}` and must be PRESENT: the vault rejects an absent or null params
   * object, so a caller cannot ask a different question by omitting it.
   */
  async listScoped(enrollmentToken?: string): Promise<ScopedInventory> {
    const response = await this.#call(
      'credential.list_scoped',
      enrollmentToken === undefined ? {} : { enrollment_token: enrollmentToken },
    )
    return decodeScopedInventory(response, this.#logger)
  }

  /**
   * One watch on a dedicated route. It never reopens or reconnects by itself: after it has
   * ended, `scopedWatchNext(outcome)` says what the caller does.
   */
  watchScoped(onNotice: (notice: ScopedWatchNotice) => void, options: ScopedWatchOptions = {}): ScopedWatch {
    const client = this.#client
    // Read the token only once: a caller may change its options for the next watch, or supply the
    // token through a getter. This watch keeps it, also for the confirming read after its end.
    const { enrollmentToken } = options
    const opened: ScopedWatchOptions = enrollmentToken === undefined ? {} : { enrollmentToken }
    return openScopedWatch(client, this.#identity, onNotice, opened, {
      readList: () => this.#send(client, 'credential.list_scoped',
        enrollmentToken === undefined ? {} : { enrollment_token: enrollmentToken }),
      heard: () => this.#heardFrom(client),
      decodeList: (reply) => decodeScopedInventory(reply, this.#logger),
      logUnknownClass: this.#logger,
    })
  }

  /** Request a policy-narrowed token without retrying or falling back to a broad token. */
  async policyToken(input: PolicyTokenRequest): Promise<PolicyToken> {
    const response = await this.#callOnce('credential.policy_token', {
      identity: input.identity,
      service: input.service,
      kind: input.kind,
      resource: input.resource,
      policy_version: input.policyVersion,
      ...(input.action === undefined ? {} : { action: input.action }),
      ...(input.actionDigest === undefined ? {} : { action_digest: input.actionDigest }),
    })
    const { token, expires_at_ms, repositories, permissions } = policyResult(response, this.#logger)
    if (typeof token !== 'string' || token.length === 0 ||
      typeof expires_at_ms !== 'number' || !Number.isSafeInteger(expires_at_ms) || expires_at_ms < 0 ||
      !isStringArray(repositories) || !isStringRecord(permissions)) {
      throw asCredentialError(response, 'invalid_response', this.#logger)
    }
    return { token, expiresAtMs: expires_at_ms, repositories, permissions }
  }

  /**
   * Fetch UTF-8 text by credential id, authorized by a grant rather than a bearer handle.
   * Use `getScopedBytes` if the payload may contain arbitrary bytes.
   *
   * `minTtlMs` is a DEMAND, not a hint: if a real upstream exchange still cannot satisfy
   * it, the vault refuses with `ttl_unsatisfiable` (class `context_overflow`) rather than
   * serving a token that will die inside the caller's own margin. That class means
   * reduce-and-retry, never wait-and-retry.
   */
  async getScoped(input: {
    credentialId: string
    enrollmentToken?: string
    minTtlMs?: number
  }): Promise<ServedCredential> {
    const response = await this.#call('credential.get_scoped', {
      credential_id: input.credentialId,
      enrollment_token: input.enrollmentToken,
      min_ttl_ms: input.minTtlMs,
    })
    return decodeCredential(response, this.#logger)
  }

  /** Fetch opaque bytes by credential id, with the same grant and TTL rules as `getScoped`. */
  async getScopedBytes(input: {
    credentialId: string
    enrollmentToken?: string
    minTtlMs?: number
  }): Promise<ServedCredentialBytes> {
    const response = await this.#call('credential.get_scoped', {
      credential_id: input.credentialId,
      enrollment_token: input.enrollmentToken,
      min_ttl_ms: input.minTtlMs,
    })
    return decodeCredentialBytes(response, this.#logger)
  }

  /**
   * Report a served credential dead, addressed by id rather than by handle.
   *
   * VERSION-FENCED: `recordVersion` must be the one this caller was SERVED. A report
   * against a since-refreshed version is accepted and does nothing, which is the point --
   * a stale report must not kill a fresh token. `accepted: true` is the receipt that the
   * report was taken, never evidence that it applied.
   */
  async reportAuthFailureScoped(input: {
    credentialId: string
    enrollmentToken?: string
    providerStatus: number
    recordVersion: number
    reporterSource: ClaustrumReporterSource
  }): Promise<void> {
    const response = await this.#call('credential.report_auth_failure', {
      credential_id: input.credentialId,
      enrollment_token: input.enrollmentToken,
      provider_status: input.providerStatus,
      record_version: input.recordVersion,
      reporter_source: input.reporterSource,
    })
    if (hasCredentialError(response)) throw asCredentialError(response, 'invalid_response', this.#logger)
    const result = isRecord(response) && isRecord(response.result) ? response.result : undefined
    if (result?.accepted !== true) throw asCredentialError(response, 'invalid_response', this.#logger)
  }

  /** Report a login condition using the version served to this caller. */
  async reportCondition(input: {
    credentialId: string
    recordVersion: number
    reason: string
    providerStatus: number
    actionUrl?: string
    enrollmentToken?: string
  }): Promise<void> {
    const response = await this.#callOnce('credential.report_condition', {
      credential_id: input.credentialId,
      record_version: input.recordVersion,
      reason: input.reason,
      provider_status: input.providerStatus,
      action_url: input.actionUrl,
      enrollment_token: input.enrollmentToken,
    })
    if (hasCredentialError(response)) throw asCredentialError(response, 'invalid_response', this.#logger)
    const result = isRecord(response) && isRecord(response.result) ? response.result : undefined
    if (result?.accepted !== true) throw asCredentialError(response, 'invalid_response', this.#logger)
  }

  /** Clear a login condition after a successful use of the served version. */
  async clearCondition(input: {
    credentialId: string
    recordVersion: number
    enrollmentToken?: string
  }): Promise<boolean> {
    const response = await this.#callOnce('credential.clear_condition', {
      credential_id: input.credentialId,
      record_version: input.recordVersion,
      enrollment_token: input.enrollmentToken,
    })
    if (hasCredentialError(response)) throw asCredentialError(response, 'invalid_response', this.#logger)
    const result = isRecord(response) && isRecord(response.result) ? response.result : undefined
    if (typeof result?.cleared !== 'boolean') throw asCredentialError(response, 'invalid_response', this.#logger)
    return result.cleared
  }

  /**
   * Fire-and-forget quota reporting: `accepted` means queued, never that the
   * usage-processing module insula applied the reading.
   * Callers should coalesce per credential and never await this on a request path.
   *
   * Reading contents are not validated here. The vault rejects top-level `credentialId`
   * and `vouched` keys and compact JSON readings over 15,360 bytes with `invalid_params`.
   */
  async reportUsageScoped(input: {
    credentialId: string
    reading: Record<string, unknown>
    enrollmentToken?: string
  }): Promise<void> {
    const response = await this.#callOnce('usage.report_scoped', {
      credential_id: input.credentialId,
      reading: input.reading,
      enrollment_token: input.enrollmentToken,
    })
    if (hasCredentialError(response)) throw asCredentialError(response, 'invalid_response', this.#logger)
    const result = isRecord(response) && isRecord(response.result) ? response.result : undefined
    if (result?.accepted !== true) throw asCredentialError(response, 'invalid_response', this.#logger)
  }

  /**
   * Propose an enrollment. The consumer mints `requestSecret` itself and sends only its
   * hash; the raw secret NEVER leaves the process, and it is what authorizes the poll.
   *
   * IDEMPOTENT ON (name, secret): re-proposing with the same secret returns the SAME
   * `requestId`. That exists because `requestId` is minted server-side, so a consumer
   * cannot persist it before proposing -- a crash in that window would otherwise leave it
   * holding a secret it cannot poll with and a name held until TTL. Persist the secret
   * BEFORE calling this, and a crash costs nothing.
   *
   * A different secret on the same name is a different caller and is refused.
   * Optional `displayName` proposes a person-facing label for operator approval. It
   * needs a vault build with enrollment display-name support; an older vault refuses
   * the `display_name` field as `invalid_params`. Omit it for older vaults.
   * Optional `requestedGrants` proposes read/list permissions for operator review.
   * Older vaults refuse `requested_grants` as `invalid_params`. Callers that want to
   * support them must choose to retry without the field themselves; the client never
   * silently drops permissions, since malformed grants have the same refusal code.
   */
  async enrollPropose(input: {
    name: string
    requestSecretHash: string
    displayName?: string
    requestedGrants?: ReadonlyArray<{
      selector: { category: string; exact?: never } | { exact: string; category?: never }
      operation: 'read' | 'list'
    }>
  }): Promise<{ requestId: string }> {
    const response = await this.#call('auth.enroll_propose', {
      proposed_name: input.name,
      request_secret_hash: input.requestSecretHash,
      ...(input.displayName !== undefined ? { display_name: input.displayName } : {}),
      ...(input.requestedGrants !== undefined ? { requested_grants: input.requestedGrants } : {}),
    })
    const result = decodeEnrollmentResult(response, this.#logger)
    const requestId = result.request_id
    if (typeof requestId !== 'string' || requestId.length === 0) {
      throw asCredentialError(response, 'invalid_response', this.#logger)
    }
    return { requestId }
  }

  /**
   * Poll a proposal. Returns `pending` until a person decides, then the token. Persist
   * the token before doing anything else with it.
   *
   * If the call fails before you have the token (the connection broke or timed out), poll
   * again with the same input. For 10 minutes after the first collection the vault answers
   * with a new token, and the one from the lost reply stops working, so use only the newest.
   * Don't poll again once a token is saved: that replaces it. A vault before 0.6.0 answers
   * `already_consumed` instead.
   */
  async enrollPoll(input: { requestId: string; requestSecret: string }): Promise<EnrollmentPollOutcome> {
    const response = await this.#callOnce('auth.enroll_poll', {
      request_id: input.requestId,
      request_secret: input.requestSecret,
    })
    return decodeEnrollmentPoll(response, this.#logger)
  }

  /**
   * Exchange a live token for its successor. The old token dies when the new one is issued.
   *
   * `expectedTokenGeneration` IS REQUIRED AND IS A FENCE, not bookkeeping: it must be the
   * generation this caller currently holds. Two rotations racing — a retry after an
   * uncertain reply, or two instances of the same consumer — would otherwise each mint a
   * successor and each invalidate the other's, leaving a consumer holding a token the
   * vault has already replaced. The vault refuses a rotation whose expectation does not
   * match, so the loser learns it lost instead of discovering it on a later spend.
   */
  async enrollRotate(input: {
    token: string
    expectedTokenGeneration: number
  }): Promise<{ token: string; tokenGeneration: number }> {
    const response = await this.#callOnce('auth.enroll_rotate', {
      token: input.token,
      expected_token_generation: input.expectedTokenGeneration,
    })
    const result = decodeEnrollmentResult(response, this.#logger)
    const token = result.token
    const generation = result.token_generation
    if (typeof token !== 'string' || token.length === 0 || typeof generation !== 'number' || !Number.isInteger(generation) || generation < 0) {
      throw asCredentialError(response, 'invalid_response', this.#logger)
    }
    return { token, tokenGeneration: generation }
  }

  close(): void {
    this.#closed = true
    this.#client.close()
  }

  /**
   * Whatever the vault sends, a refusal too, proves that this connection works, so the next
   * loss is repaired at once. Something late from a replaced connection proves nothing.
   */
  #heardFrom(client: ClaustrumTransport): void {
    if (client !== this.#client) return
    this.#unprovenReconnects = 0
    this.#nextReconnectAt = 0
  }

  /** Sends one request on this connection, never again on another. */
  async #send(client: ClaustrumTransport, method: string, params: unknown): Promise<unknown> {
    const response = await client.call(CLAUSTRUM_MODULE_ID, method, params, {
      identity: this.#identity,
      consumerIdentity: null,
    })
    this.#heardFrom(client)
    return response
  }

  async #callOnce(method: string, params: unknown): Promise<unknown> {
    const sentClient = this.#client
    try {
      return await this.#send(sentClient, method, params)
    } catch (error) {
      // The vault may have committed the write. Reconnecting can help future
      // calls, but must not resend this one or replace its original error.
      if (this.#client === sentClient && this.#shouldReconnect(error)) {
        void this.#reconnect().catch(() => {})
      }
      throw this.#asTransportError(error)
    }
  }

  async #call(method: string, params: unknown): Promise<unknown> {
    const sentClient = this.#client
    try {
      return await this.#send(sentClient, method, params)
    } catch (error) {
      if (!this.#shouldReconnect(error)) throw this.#asTransportError(error)
      try {
        if (this.#client === sentClient) await this.#reconnect()
        return await this.#send(this.#client, method, params)
      } catch (recoveryError) {
        // Report the call's own failure, not the recovery's. A failed reconnect would
        // otherwise replace the original call's code with `transport_error`, so
        // the one actionable code would appear once and every later diagnostic would
        // name a transport failure that never happened. Only a failure that carried no
        // code at all has nothing to preserve.
        throw this.#transportErrorCode(error) === undefined
          ? this.#asTransportError(recoveryError)
          : this.#asTransportError(error)
      }
    }
  }

  #transportErrorCode(error: unknown): string | undefined {
    return error instanceof SubcCallError && error.code ? error.code : undefined
  }

  #asTransportError(error: unknown): ClaustrumCredentialError {
    if (error instanceof ClaustrumCredentialError) return error
    const code = this.#transportErrorCode(error)
    if (code !== undefined && error instanceof SubcCallError &&
      error.kind === 'terminal' && !isRetryableRouteOpenRefusal(error)) {
      return new ClaustrumCredentialError(code, 'permanent', 'gone')
    }
    return new ClaustrumCredentialError(code ?? 'transport_error', 'transient', 'retry')
  }

  #shouldReconnect(error: unknown): boolean {
    return (
      !this.#closed &&
      error instanceof SubcCallError &&
      error.kind === 'terminal' &&
      (error.code === undefined || isRetryableRouteOpenRefusal(error))
    )
  }

  async #reconnect(): Promise<void> {
    if (this.#closed) throw new Error('Claustrum client is closed')
    if (this.#reconnecting) {
      await this.#reconnecting
      return
    }
    if (Date.now() < this.#nextReconnectAt) throw new Error('Claustrum client reconnect is backed off')
    this.#reconnecting = this.#replaceConnection().finally(() => {
      this.#reconnecting = null
    })
    await this.#reconnecting
  }

  async #replaceConnection(): Promise<void> {
    try {
      const client = await this.#connector({
        connectionFile: this.#connectionFile,
        handshakeTimeoutMs: this.#handshakeTimeoutMs,
      })
      if (this.#closed) {
        client.close()
        throw new Error('Claustrum client is closed')
      }
      const previous = this.#client
      this.#client = client
      previous.close()
    } finally {
      // Also after a successful connect: the service can accept connections while the vault
      // behind it is still away. Only `#heardFrom` ends the pause early.
      this.#nextReconnectAt = Date.now() + Math.min(
        FIRST_RECONNECT_PAUSE_MS * 2 ** this.#unprovenReconnects,
        MAX_RECONNECT_PAUSE_MS,
      )
      this.#unprovenReconnects += 1
    }
  }
}

/**
 * A row from the caller's own grant-covered inventory.
 *
 * Selection fields answer different questions. Pick by what you are about
 * to do with the token:
 *
 * - `providerIds` — operator-assigned catalog provider ids; match exactly, with no fallback.
 * - `authMethod` — the closed authentication method derived from the unsealed record,
 *   not the id spelling. Absent on sign/open-only rows or when no method is defined.
 *
 * - `refreshAdapter` — whose PROTOCOL the credential speaks. Use it when the token
 *   goes to a provider's own endpoints. Anything else is invalid there.
 * - `serves` — which model VENDORS are reachable through it. Use it when choosing
 *   where a model can be served from, and the protocol is not yours to care about.
 *
 * Never infer these fields from the id spelling. A credential reaching Anthropic models
 * through OpenRouter still speaks OpenRouter's protocol, not Anthropic's.
 */
export interface ScopedInventoryRow {
  readonly id: string
  /** Opaque reference to the current shared item, when known. Not an account or value ID. */
  readonly sameKey?: string
  /** Vault catalog service key, not a routing provider id. */
  readonly provider?: string
  /** Read-time join key for Fusiform's provider card, not a stored routing id. */
  readonly fusiformProviderId?: string
  readonly hosts?: readonly string[]
  /** Exact audience URL for a remote MCP login. */
  readonly resource?: string
  readonly scopes?: readonly string[]
  readonly incarnation?: string
  /** First observation of the effective tier; absent when unknown. */
  readonly planTierObservedAtMs?: number
  /** Operator's effective start; fall back to planTierObservedAtMs when absent. */
  readonly planTierSinceMs?: number
  /** End of a local login that the vault can't renew, in Unix milliseconds, when known and
   * visible: a one-year Claude token, a Devin or DigitalOcean login, or an MCP login without a
   * refresh token. After it, only a Claude token may still be served.
   * Values outside JavaScript's safe integer range may be rounded. */
  readonly tokenEndsAtMs?: number
  /** When a person's sign-in was last saved on the vault's computer, in Unix milliseconds.
   * A token renewal keeps it, so a changed value means that the person signed in again.
   * Absent when unknown, which includes copies, keys and older vaults. */
  readonly signedInAtMs?: number
  /** `true` when another computer holds the login. This vault must reach that computer
   * to fetch a token. Prefer a local login for the same account if one is available.
   * Absent on every other row and on all rows from older vaults. */
  readonly sharedCopy?: boolean
  /** A provider condition separate from state. Future reasons are open strings. */
  readonly condition?: { readonly reason: string; readonly sinceMs: number }
  /** Recorded GitHub App identity. The decimal App ID stays a string to preserve precision. */
  readonly githubApp?: { readonly appId: string; readonly slug: string }
  readonly categories: readonly string[]
  readonly credentialType: string
  readonly serves: readonly string[]
  /**
   * Stored routing ids, defaulted at creation or operator-assigned; empty when unset.
   * Always present on this type.
   * A daemon older than the field omits it from the wire, and that decodes as empty,
   * which is also what an unmapped credential reports.
   */
  readonly providerIds: readonly string[]
  /**
   * Subscription tier to price this account by; absent means unknown. An operator's
   * `ck auth set-plan` value takes precedence over the tier detected from the provider;
   * `planTierSource` says which one this is.
   */
  readonly planTier?: string
  readonly planTierSource?: 'operator' | 'detected'
  /** Absent or unrecognised values decode as `unknown`. */
  readonly chargeBasis: 'metered_api' | 'subscription_included' | 'unknown'
  readonly chargeBasisSource: 'override' | 'plan' | 'method' | 'unknown'
  /** The monthly free allowance of a key that is billed per use, exactly as a person entered
   * it: a decimal `amount` and what it counts, for example `request`. The vault only keeps
   * the setting; it doesn't count use or apply the credit. Absent when none is set, and from
   * older vaults. */
  readonly chargeAllowance?: { readonly amount: string; readonly unit: string }
  readonly authMethod?: 'apikey' | 'chatgpt' | 'antigravity' | 'oauth' | 'gateway'
  /**
   * Which provider protocol this credential speaks. Absent for static keys.
   *
   * SELECT ON THIS, NOT ON `serves`, WHEN THE TOKEN GOES TO A PROVIDER'S OWN ENDPOINTS.
   * Measured on a live vault: eight rows serve Anthropic models and only five are Claude
   * OAuth -- openrouter, antigravity and cursor reach Anthropic models through their own
   * APIs. The id spelling does not separate them either: two contain no "anthropic" at
   * all, and `credentialType === 'oauth'` catches antigravity and cursor too.
   */
  readonly refreshAdapter?: string
  readonly state: string
  readonly recordVersion: number
  readonly operations: readonly string[]
  /**
   * NOT SERVED TODAY. The field is absent from `ListScopedCredential`, so this is always
   * null; it is declared because a consumer's discovery high-water mark needs it and the
   * absence should be visible in the type rather than discovered at runtime.
   */
  readonly createdAtMs: number | null
  readonly accountId?: string
  readonly email?: string
  readonly orgName?: string
  /** Provider organization learned for this API key, independent of accountId. */
  readonly orgId?: string
  /** Per-person ChatGPT identity, absent when the vault has not established it. */
  readonly personId?: string
}

/**
 * An inventory reply: the covered rows, plus the cursor that says whether they moved.
 *
 * `view` is a DIGEST OVER WHAT THIS CALLER CAN SEE — ids, categories, state, operations —
 * and deliberately NOT over `record_version`, so a routine token refresh does not move it.
 * Compare it against the previous call's to decide whether to reconcile at all; it is an
 * opaque string and nothing but equality is defined on it.
 *
 * `grants` and `grantTuples` say what this caller is GRANTED, independent of what those
 * grants currently reach. They are the only way to tell two empty listings apart:
 *
 * - `rows: []` with `grants === 0`: the caller holds no grant at all. The remedy is a
 *   grant (`ck auth grant`).
 * - `rows: []` with `grants > 0`: the caller holds a grant that currently reaches no
 *   credential, typically a category no credential carries yet. The remedy is on the
 *   credential side (`ck auth set-category`, or `ck auth reclassify --from-registry` for
 *   credentials created before categories existed), not another grant.
 *
 * `grantTuples` lists each grant as `{ selectorKind, selector, operation }` (for example
 * `{ selectorKind: 'category', selector: 'openai-native', operation: 'read' }`), so a
 * consumer can name the selector that matched nothing. `grants` is its length.
 *
 * Both are `undefined` when the vault is too old to send them. That means "unknown",
 * not "no grant": do not read an absent count as zero.
 */
export interface ScopedInventory {
  readonly rows: readonly ScopedInventoryRow[]
  /** Credential rows omitted from `rows`, identified by id or their zero-based index. */
  readonly undecodableRows?: readonly string[]
  readonly view: string
  readonly grants: number | undefined
  readonly grantTuples: readonly ScopedGrantTuple[] | undefined
}

/** One grant the caller holds, as the vault's `list_scoped` reply names it. */
export interface ScopedGrantTuple {
  /** `exact` or `category`; decoded as an open string. */
  readonly selectorKind: string
  /** A credential id for `exact`, a bare category name for `category`. */
  readonly selector: string
  /** The granted operation, e.g. `read` or `list`; decoded as an open string. */
  readonly operation: string
}

const GRANT_TUPLE_KEYS = ['operation', 'selector', 'selector_kind'] as const

/**
 * Exported for the golden-reply test only; `index.ts` re-exports by name, so this does not
 * widen the published surface. The test drives THIS function rather than asserting keys,
 * because a key check passes on a decoder that reads the wrong key.
 */
export function decodeScopedInventory(
  response: unknown,
  logUnknownClass: (errorClass: string) => void,
): ScopedInventory {
  if (hasCredentialError(response)) throw asCredentialError(response, 'invalid_response', logUnknownClass)
  const result = isRecord(response) && isRecord(response.result) ? response.result : undefined
  const rows = result?.credentials
  if (!Array.isArray(rows)) throw asCredentialError(response, 'invalid_response', logUnknownClass)
  // THE CURSOR IS NOT OPTIONAL. Dropping it silently, as this decoder did in 0.2.0, leaves
  // a consumer unable to tell "nothing changed" from "I did not ask", so it reconciles
  // every poll or not at all.
  const view = result?.view
  if (typeof view !== 'string' || view.length === 0) {
    throw asCredentialError(response, 'invalid_response', logUnknownClass)
  }
  const decodeRow = (row: unknown): ScopedInventoryRow => {
    if (!isRecord(row)) throw asCredentialError(response, 'invalid_response', logUnknownClass)
    const recordVersion = asRecordVersion(row.record_version)
    if (recordVersion === undefined) {
      throw asCredentialError(response, 'invalid_record_version', logUnknownClass)
    }
    const strings = (value: unknown): readonly string[] => {
      if (!Array.isArray(value) || !value.every((entry) => typeof entry === 'string')) {
        throw asCredentialError(response, 'invalid_response', logUnknownClass)
      }
      return value
    }
    // THE FIELD IS `id`, NOT `credential_id`. `get` and `status` echo `credential_id`
    // for binding verification; an inventory row IS the credential, so it does not name
    // the concept twice. Reading the wrong key yields undefined for every row and says
    // nothing about why -- which is exactly what it did to my own probe.
    // THE WIRE KEY IS `type`, NOT `credential_type`. The Rust field is named
    // `credential_type` (because `type` is a keyword) and carries
    // `#[serde(rename = "type")]`, so the FIELD name and the WIRE name differ and reading
    // the field name gets undefined for every row.
    //
    // Second instance of this exact mistake in one evening: my probe read
    // `credential_id` where the row says `id` and printed "?" for all seventeen. Both
    // times I wrote the decoder from the Rust struct rather than from a served payload,
    // which is the habit this test exists to break.
    if (typeof row.id !== 'string' || typeof row.type !== 'string' || typeof row.state !== 'string') {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    const sameKey = row.same_key
    if (sameKey !== undefined && (typeof sameKey !== 'string' || sameKey.length !== 32 || /[^0-9a-f]/.test(sameKey))) {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    const createdAtMs =
      row.created_at_ms === undefined || row.created_at_ms === null
        ? null
        : typeof row.created_at_ms === 'number' && Number.isFinite(row.created_at_ms)
          ? row.created_at_ms
          : undefined
    if (createdAtMs === undefined) throw asCredentialError(response, 'invalid_response', logUnknownClass)
    // A negative end assertion refuses trailing newlines too; JavaScript's $ accepts one.
    const planTier = row.plan_tier
    if (planTier !== undefined && (typeof planTier !== 'string' || !/^[a-z][a-z0-9_]{0,31}(?![\s\S])/.test(planTier))) {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    const authMethod = row.auth_method
    const provider = row.provider ?? undefined
    const fusiformProviderId = row.fusiform_provider_id ?? undefined
    const hosts = row.hosts ?? undefined
    const resource = row.resource ?? undefined
    const scopes = row.scopes ?? undefined
    const incarnation = row.incarnation ?? undefined
    const planTierObservedAtMs = row.plan_tier_observed_at_ms ?? undefined
    const planTierSinceMs = row.plan_tier_since_ms
    if (planTierSinceMs !== undefined &&
      (typeof planTierSinceMs !== 'number' || !Number.isSafeInteger(planTierSinceMs) || planTierSinceMs < 0)) {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    const tokenEndsAtMs = row.token_ends_at_ms
    if (tokenEndsAtMs !== undefined && (typeof tokenEndsAtMs !== 'number' || !Number.isInteger(tokenEndsAtMs))) {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    const signedInAtMs = row.signed_in_at_ms
    if (signedInAtMs !== undefined && (typeof signedInAtMs !== 'number' || !Number.isInteger(signedInAtMs))) {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    const sharedCopy = row.shared_copy
    if (sharedCopy !== undefined && typeof sharedCopy !== 'boolean') {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    const rawCondition = row.condition
    let condition: ScopedInventoryRow['condition']
    if (rawCondition !== undefined) {
      if (!isRecord(rawCondition) || typeof rawCondition.reason !== 'string' ||
        typeof rawCondition.since_ms !== 'number' || !Number.isSafeInteger(rawCondition.since_ms) ||
        rawCondition.since_ms < 0) {
        throw asCredentialError(response, 'invalid_response', logUnknownClass)
      }
      condition = { reason: rawCondition.reason, sinceMs: rawCondition.since_ms }
    }
    const rawGitHubApp = row.github_app
    let githubApp: ScopedInventoryRow['githubApp']
    if (rawGitHubApp !== undefined) {
      if (!isRecord(rawGitHubApp) || typeof rawGitHubApp.app_id !== 'string' || rawGitHubApp.app_id.length === 0 ||
        typeof rawGitHubApp.slug !== 'string' || rawGitHubApp.slug.length === 0) {
        throw asCredentialError(response, 'invalid_response', logUnknownClass)
      }
      githubApp = { appId: rawGitHubApp.app_id, slug: rawGitHubApp.slug }
    }
    if (
      !isOptionalString(provider) || !isOptionalString(fusiformProviderId) || !isOptionalString(resource) ||
      (hosts !== undefined && !isStringArray(hosts)) || !isOptionalString(incarnation) ||
      (scopes !== undefined && !isStringArray(scopes)) ||
      (planTierObservedAtMs !== undefined &&
        (typeof planTierObservedAtMs !== 'number' || !Number.isSafeInteger(planTierObservedAtMs)))
    ) {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    const planTierSource = row.plan_tier_source
    if (planTierSource !== undefined && planTierSource !== 'operator' && planTierSource !== 'detected') {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    const rawChargeBasis = row.charge_basis ?? undefined
    const rawChargeBasisSource = row.charge_basis_source ?? undefined
    if (!isOptionalString(rawChargeBasis) || !isOptionalString(rawChargeBasisSource)) {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    const chargeBasis = rawChargeBasis === 'metered_api' || rawChargeBasis === 'subscription_included'
      ? rawChargeBasis : 'unknown'
    const chargeBasisSource = rawChargeBasisSource === 'override' || rawChargeBasisSource === 'plan' || rawChargeBasisSource === 'method'
      ? rawChargeBasisSource : 'unknown'
    const rawAllowance = row.charge_allowance ?? undefined
    let chargeAllowance: ScopedInventoryRow['chargeAllowance']
    if (rawAllowance !== undefined) {
      if (!isRecord(rawAllowance) || typeof rawAllowance.amount !== 'string' || rawAllowance.amount.length === 0 ||
        typeof rawAllowance.unit !== 'string' || rawAllowance.unit.length === 0) {
        throw asCredentialError(response, 'invalid_response', logUnknownClass)
      }
      chargeAllowance = { amount: rawAllowance.amount, unit: rawAllowance.unit }
    }
    if (
      authMethod !== undefined &&
      authMethod !== 'apikey' && authMethod !== 'chatgpt' &&
      authMethod !== 'antigravity' && authMethod !== 'oauth' && authMethod !== 'gateway'
    ) {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    if (!isOptionalString(row.refresh_adapter)) {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    if (!isOptionalString(row.account_id) || !isOptionalString(row.email) || !isOptionalString(row.org_name)) {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    // Person ids use the same bounded ASCII validation as organization ids.
    const personId = row.person_id
    if (!isOptionalProviderId(personId)) {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    // The vault accepts 1–128 bytes from this ASCII alphabet only.
    const orgId = row.org_id
    if (!isOptionalProviderId(orgId)) {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    return {
      id: row.id,
      ...(sameKey === undefined ? {} : { sameKey }),
      provider,
      fusiformProviderId,
      hosts,
      ...(resource === undefined ? {} : { resource }),
      ...(scopes === undefined ? {} : { scopes }),
      incarnation,
      planTierObservedAtMs,
      planTierSinceMs,
      ...(tokenEndsAtMs === undefined ? {} : { tokenEndsAtMs }),
      ...(signedInAtMs === undefined ? {} : { signedInAtMs }),
      ...(sharedCopy === undefined ? {} : { sharedCopy }),
      ...(condition === undefined ? {} : { condition }),
      ...(githubApp === undefined ? {} : { githubApp }),
      categories: strings(row.categories),
      credentialType: row.type,
      serves: strings(row.serves),
      // ABSENT DECODES AS EMPTY, PRESENT MUST BE AN ARRAY. Daemons before provider ids
      // existed omit the key, and refusing that would fail the whole listing against a
      // still-supported daemon. Absent and empty mean the same thing to every consumer:
      // no ids set. A present non-array is a malformed reply and still refuses.
      providerIds: row.provider_ids === undefined ? [] : strings(row.provider_ids),
      authMethod,
      planTier,
      planTierSource,
      chargeBasis,
      chargeBasisSource,
      ...(chargeAllowance === undefined ? {} : { chargeAllowance }),
      state: row.state,
      refreshAdapter: row.refresh_adapter,
      recordVersion,
      operations: strings(row.operations),
      createdAtMs,
      accountId: row.account_id,
      email: row.email,
      orgName: row.org_name,
      ...(orgId === undefined ? {} : { orgId }),
      ...(personId === undefined ? {} : { personId }),
    }
  }
  const decoded: ScopedInventoryRow[] = []
  const undecodableRows: string[] = []
  for (const [index, row] of rows.entries()) {
    try {
      decoded.push(decodeRow(row))
    } catch (error) {
      if (!(error instanceof ClaustrumCredentialError)) throw error
      const id = isRecord(row) && typeof row.id === 'string' ? row.id : `row ${index}`
      undecodableRows.push(`${id}: ${error.code}`)
    }
  }
  // ABSENT IS UNKNOWN, PRESENT MUST BE WELL-FORMED. A vault from before these fields
  // omits both, and refusing that would fail every listing against a still-supported
  // vault. A present but malformed value is a broken reply, and decoding it leniently
  // would hand the caller a grant count it cannot trust to tell "no grant" from "a grant
  // that reaches nothing".
  const rawGrants = result?.grants
  let grants: number | undefined
  if (rawGrants !== undefined) {
    if (typeof rawGrants !== 'number' || !Number.isSafeInteger(rawGrants) || rawGrants < 0) {
      throw asCredentialError(response, 'invalid_response', logUnknownClass)
    }
    grants = rawGrants
  }
  const rawTuples = result?.grant_tuples
  let grantTuples: ScopedGrantTuple[] | undefined
  if (rawTuples !== undefined) {
    if (!Array.isArray(rawTuples)) throw asCredentialError(response, 'invalid_response', logUnknownClass)
    grantTuples = rawTuples.map((tuple) => {
      if (
        !isRecord(tuple) ||
        Object.keys(tuple).length !== GRANT_TUPLE_KEYS.length ||
        !GRANT_TUPLE_KEYS.every((key) => typeof tuple[key] === 'string')
      ) {
        throw asCredentialError(response, 'invalid_response', logUnknownClass)
      }
      return {
        selectorKind: tuple.selector_kind as string,
        selector: tuple.selector as string,
        operation: tuple.operation as string,
      }
    })
  }
  return {
    rows: decoded, view, grants, grantTuples,
    ...(undecodableRows.length === 0 ? {} : { undecodableRows }),
  }
}

/** What a poll found. `pending` is not an error: the operator has not decided yet. */
export type EnrollmentPollOutcome =
  | { readonly status: 'pending' }
  | { readonly status: 'approved'; readonly name: string; readonly token: string; readonly tokenGeneration: number }
  | { readonly status: 'denied' }

function decodeEnrollmentResult(
  response: unknown,
  logUnknownClass: (errorClass: string) => void,
): Record<string, unknown> {
  if (hasCredentialError(response)) throw asCredentialError(response, 'invalid_response', logUnknownClass)
  const result = isRecord(response) && isRecord(response.result) ? response.result : undefined
  if (result === undefined) throw asCredentialError(response, 'invalid_response', logUnknownClass)
  return result
}

function decodeEnrollmentPoll(
  response: unknown,
  logUnknownClass: (errorClass: string) => void,
): EnrollmentPollOutcome {
  const result = decodeEnrollmentResult(response, logUnknownClass)
  const status = result.status
  if (status === 'pending') return { status: 'pending' }
  if (status === 'denied') return { status: 'denied' }
  if (status !== 'approved') throw asCredentialError(response, 'invalid_response', logUnknownClass)
  const { name, token, token_generation: generation } = result
  if (
    typeof name !== 'string' ||
    typeof token !== 'string' ||
    token.length === 0 ||
    typeof generation !== 'number' ||
    !Number.isInteger(generation)
  ) {
    throw asCredentialError(response, 'invalid_response', logUnknownClass)
  }
  return { status: 'approved', name, token, tokenGeneration: generation }
}
