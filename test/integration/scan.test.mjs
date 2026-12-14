// Scans a real Sanity project seeded by ./seed.mjs. Skipped unless SANITY_INTEGRATION_PROJECT is set.
// Run with: SANITY_INTEGRATION_PROJECT=<id> npm run test:integration
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import {mkdtempSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {datasets, PRIVATE_DATASET, PUBLIC_DATASET, secrets} from './fixture.mjs'

// Pinned: this runs with the token in its environment, so it should never pick up a new release unreviewed.
const SANITY_CLI = '@sanity/cli@8.41.0'

const projectId = process.env.SANITY_INTEGRATION_PROJECT
const skip = projectId ? false : 'SANITY_INTEGRATION_PROJECT is not set'
const cli = new URL('../../dist/cli.js', import.meta.url).pathname

function scan(args, env = {}) {
  const res = spawnSync('node', [cli, '--json', ...args], {encoding: 'utf8', env: {...process.env, ...env}, timeout: 120_000})
  const results = res.stdout ? JSON.parse(res.stdout) : []
  for (const secret of Object.values(secrets)) assert.ok(!res.stdout.includes(secret), 'raw secrets are never printed')
  return {...res, results}
}

const found = (result) => result.findings.map((f) => [f.documentId, f.ruleId, f.fieldPath]).sort()
const expected = (dataset, {anonymous = false, entropy = false} = {}) =>
  datasets[dataset]
    .filter((e) => !anonymous || (!e.draft && !e.dotted))
    .flatMap((e) => [...e.expect, ...(entropy ? e.entropy ?? [] : [])].map(([rule, path]) => [e.doc._id, rule, path]))
    .sort()

test('scans every dataset in the project, including drafts and dot-prefixed documents', {skip}, () => {
  const {status, results, stderr} = scan(['--project', projectId, '--no-verify'])
  assert.equal(status, 1, stderr)
  for (const dataset of [PUBLIC_DATASET, PRIVATE_DATASET]) {
    const result = results.find((r) => r.source === `${projectId}/${dataset}`)
    assert.ok(result, `${dataset} was scanned`)
    assert.deepEqual(found(result), expected(dataset), dataset)
  }
})

test('--entropy adds the random value in a secret-named field and nothing else', {skip}, () => {
  const {results} = scan(['--project', projectId, '--dataset', PUBLIC_DATASET, '--no-verify', '--entropy'])
  assert.deepEqual(found(results[0]), expected(PUBLIC_DATASET, {entropy: true}))
})

test('--anonymous sees only published documents in the public dataset', {skip}, () => {
  const {results} = scan(['--project', projectId, '--dataset', PUBLIC_DATASET, '--anonymous'], {SANITY_AUTH_TOKEN: ''})
  assert.deepEqual(found(results[0]), expected(PUBLIC_DATASET, {anonymous: true}))
})

test('--anonymous reports the private dataset as unreadable rather than clean', {skip}, () => {
  const {results, stderr} = scan(['--project', projectId, '--dataset', PRIVATE_DATASET, '--anonymous'])
  assert.equal(results[0].documents, 0)
  assert.match(stderr, /private or empty/)
})

test('fake Sanity tokens are checked against the real API and reported as not live', {skip}, () => {
  const {results} = scan(['--project', projectId, '--dataset', PRIVATE_DATASET])
  assert.deepEqual(results[0].findings.map((f) => f.verified), ['invalid'])
})

test('a real `sanity dataset export` file gives the same results as the API', {skip}, () => {
  const file = join(mkdtempSync(join(tmpdir(), 'export-')), 'export.tar.gz')
  const exported = spawnSync('npx', ['-y', `--package=${SANITY_CLI}`, 'sanity', 'dataset', 'export', PUBLIC_DATASET, file, '--project', projectId, '--no-assets'], {
    encoding: 'utf8',
    timeout: 300_000,
  })
  assert.equal(exported.status, 0, exported.stderr)
  const {results} = scan(['--file', file])
  assert.deepEqual(found(results[0]), expected(PUBLIC_DATASET))
})

test('an invalid token and a missing dataset give clear errors', {skip}, () => {
  const badToken = scan(['--project', projectId, '--dataset', PUBLIC_DATASET], {SANITY_AUTH_TOKEN: 'skNotARealToken'})
  assert.equal(badToken.status, 2)
  assert.match(badToken.stderr, /expired or invalid/)
  const missing = scan(['--project', projectId, '--dataset', 'does-not-exist', '--no-verify'])
  assert.equal(missing.status, 2)
  assert.match(missing.stderr, /404/)
})
