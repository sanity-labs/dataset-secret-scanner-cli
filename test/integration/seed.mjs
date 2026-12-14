#!/usr/bin/env node
// Creates the integration datasets and writes the fixture documents, replacing any earlier copies.
// Usage: SANITY_INTEGRATION_PROJECT=<id> SANITY_AUTH_TOKEN=<token with write access> node test/integration/seed.mjs
// Without SANITY_AUTH_TOKEN it uses your `sanity login` session. Run it locally: CI only gets a read-only token.
import {resolveToken} from '../../dist/sources.js'
import {datasets, PUBLIC_DATASET} from './fixture.mjs'

const projectId = process.env.SANITY_INTEGRATION_PROJECT
const token = resolveToken()
if (!projectId || !token) {
  console.error('Set SANITY_INTEGRATION_PROJECT, and SANITY_AUTH_TOKEN or run `npx sanity login`.')
  process.exit(2)
}

const api = `https://${projectId}.api.sanity.io`
const headers = {Authorization: `Bearer ${token}`, 'Content-Type': 'application/json'}

const existing = await fetch(`${api}/v2021-06-07/datasets`, {headers})
if (!existing.ok) throw new Error(`Listing datasets: ${existing.status} ${await existing.text()}`)
const current = new Map((await existing.json()).map((d) => [d.name, d.aclMode]))

for (const [dataset, entries] of Object.entries(datasets)) {
  const aclMode = dataset === PUBLIC_DATASET ? 'public' : 'private'
  if (current.get(dataset) !== aclMode) {
    const method = current.has(dataset) ? 'PATCH' : 'PUT'
    const res = await fetch(`${api}/v2021-06-07/datasets/${dataset}`, {method, headers, body: JSON.stringify({aclMode})})
    if (!res.ok) throw new Error(`Setting up ${dataset}: ${res.status} ${await res.text()}`)
  }

  const mutations = entries.map(({doc}) => ({createOrReplace: doc}))
  const res = await fetch(`${api}/v2024-01-01/data/mutate/${dataset}`, {method: 'POST', headers, body: JSON.stringify({mutations})})
  if (!res.ok) throw new Error(`Seeding ${dataset}: ${res.status} ${await res.text()}`)
  console.log(`${dataset} (${aclMode}): ${entries.length} documents`)
}
