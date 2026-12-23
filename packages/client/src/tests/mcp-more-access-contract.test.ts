import { expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { decodeScopedInventory } from '../wire'

const { cases } = JSON.parse(readFileSync(new URL(
  '../../../../crates/credentials-module/tests/fixtures/mcp-more-access-v1/cases.json',
  import.meta.url,
), 'utf8'))

const row = (name: string, when: string) => {
  const inventory = decodeScopedInventory({ result: cases[name][when]['credential.list_scoped'] }, () => {})
  expect(inventory.undecodableRows).toBeUndefined()
  expect(inventory.rows).toHaveLength(1)
  return inventory.rows[0]!
}

test('list_scoped decodes what an MCP server granted and when the person signed in', () => {
  const before = row('more_access_added', 'listings_before')
  expect(before.scopes).toEqual(['account:read', 'user:read'])
  expect(before.signedInAtMs).toBe(1_755_000_000_000)
  const after = row('more_access_added', 'listings_after')
  expect(after.scopes).toEqual(['account:read', 'user:read', 'workers:write'])
  expect(after.signedInAtMs).toBe(1_755_000_060_000)
})

test('a sign-in from before both members leaves them out', () => {
  const old = row('old_record', 'listings_after')
  expect(Object.hasOwn(old, 'scopes')).toBe(false)
  expect(Object.hasOwn(old, 'signedInAtMs')).toBe(false)
})
