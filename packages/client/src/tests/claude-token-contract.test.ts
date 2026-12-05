import { expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { decodeScopedInventory } from '../wire'

test('list_scoped decodes the producer sample with and without a token end date', () => {
  const response: unknown = JSON.parse(readFileSync(new URL(
    '../../../../crates/credentials-module/tests/vectors/claude-token-v1/list-scoped.json',
    import.meta.url,
  ), 'utf8'))
  const inventory = decodeScopedInventory(response, () => {})
  expect(inventory.undecodableRows).toBeUndefined()
  expect(inventory.rows.map((row) => row.id)).toEqual([
    'oauth:anthropic:dated', 'oauth:anthropic:refreshing',
  ])
  expect(inventory.rows[0]?.tokenEndsAtMs).toBe(1_735_689_600_000)
  expect(Object.hasOwn(inventory.rows[1]!, 'tokenEndsAtMs')).toBe(false)
})
