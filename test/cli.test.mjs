import {test} from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync, spawnSync} from 'node:child_process'
import {mkdtempSync, mkdirSync, readFileSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {pathToFileURL} from 'node:url'

const cli = new URL('../dist/cli.js', import.meta.url).pathname
const robot = 'sk' + 'a1B2c3D4e5'.repeat(18).slice(0, 178)

function fixture() {
  const dir = mkdtempSync(join(tmpdir(), 'scanner-'))
  const root = join(dir, 'production-export-2026-12-10t12-00-00-000z')
  mkdirSync(join(root, 'images'), {recursive: true})
  const docs = [
    {_id: 'clean', _type: 'post', title: 'Nothing to see here'},
    {_id: 'secrets.sanity', _type: 'secrets', secrets: {token: robot}},
  ]
  writeFileSync(join(root, 'data.ndjson'), docs.map((d) => JSON.stringify(d)).join('\n') + '\n')
  writeFileSync(join(root, 'images', 'big.png'), Buffer.alloc(70_000, 1))
  execFileSync('tar', ['-czf', join(dir, 'export.tar.gz'), '-C', dir, 'production-export-2026-12-10t12-00-00-000z'])
  return {ndjson: join(root, 'data.ndjson'), archive: join(dir, 'export.tar.gz')}
}

for (const kind of ['ndjson', 'archive']) {
  test(`--file scans ${kind} exports and never prints the raw token`, () => {
    const path = fixture()[kind]
    const res = spawnSync('node', [cli, '--file', path, '--json', '--no-verify'], {encoding: 'utf8'})
    assert.equal(res.status, 1, res.stderr)
    assert.ok(!res.stdout.includes(robot))
    const [result] = JSON.parse(res.stdout)
    assert.equal(result.documents, 2)
    assert.deepEqual(result.findings.map((f) => [f.ruleId, f.documentId, f.fieldPath]), [
      ['sanity-robot-token', 'secrets.sanity', 'secrets.token'],
    ])
  })
}

// Fails any provider call, so a status of 'error' means the scanner tried the network.
function noNetwork() {
  const preload = join(mkdtempSync(join(tmpdir(), 'scanner-')), 'no-network.mjs')
  writeFileSync(preload, "globalThis.fetch = async () => { throw new Error('network') }\n")
  return pathToFileURL(preload).href
}

test('--file makes no live checks unless --verify is passed', () => {
  const {archive} = fixture()
  const preload = noNetwork()
  const statuses = (args) => {
    const res = spawnSync('node', ['--import', preload, cli, '--file', archive, '--json', ...args], {encoding: 'utf8'})
    assert.equal(res.status, 1, res.stderr)
    return JSON.parse(res.stdout)[0].findings.map((f) => f.verified)
  }
  assert.deepEqual(statuses([]), ['skipped'])
  assert.deepEqual(statuses(['--verify']), ['error'])
})

test('--verify and --no-verify together is an error', () => {
  const res = spawnSync('node', [cli, '--file', fixture().ndjson, '--verify', '--no-verify'], {encoding: 'utf8'})
  assert.equal(res.status, 2)
  assert.match(res.stderr, /either --verify or --no-verify/)
})

test('exits 0 when clean and 2 without arguments', () => {
  const dir = mkdtempSync(join(tmpdir(), 'scanner-'))
  writeFileSync(join(dir, 'data.ndjson'), JSON.stringify({_id: 'a', _type: 'post', title: 'hello world'}) + '\n')
  assert.equal(spawnSync('node', [cli, '--file', join(dir, 'data.ndjson'), '--no-verify']).status, 0)
  assert.equal(spawnSync('node', [cli]).status, 2)
})

test('--anonymous requires --dataset', () => {
  const res = spawnSync('node', [cli, '--project', 'abc123', '--anonymous'], {encoding: 'utf8'})
  assert.equal(res.status, 2)
  assert.match(res.stderr, /--anonymous needs --dataset/)
})

test('project mode checks Sanity tokens by default and contacts no other provider', () => {
  const dir = mkdtempSync(join(tmpdir(), 'scanner-'))
  const live = 'sk' + 'Q9w8E7r6T5'.repeat(18).slice(0, 178)
  const docs = [
    {_id: 'a', _type: 't', token: robot},
    {_id: 'b', _type: 't', token: live},
    {_id: 'c', _type: 't', gh: 'ghp_' + 'a1B2c3D4e5'.repeat(4).slice(0, 36)},
  ]
  const run = (...args) => {
    const log = join(dir, `log-${args.join('')}`)
    writeFileSync(log, '')
    const res = spawnSync('node', ['--import', new URL('./fixtures/mock-fetch.mjs', import.meta.url).pathname, cli, '--project', 'abc123', ...args], {
      encoding: 'utf8',
      env: {...process.env, SANITY_AUTH_TOKEN: 'test-token', MOCK_DOCS: JSON.stringify(docs), MOCK_LOG: log, MOCK_LIVE_TOKEN: live},
    })
    return {...res, urls: readFileSync(log, 'utf8').trim().split('\n')}
  }

  const def = run()
  assert.equal(def.status, 1, def.stderr)
  assert.deepEqual(def.urls.filter((u) => !u.includes('.api.sanity.io/')), [
    'https://api.sanity.io/v2021-06-07/users/me',
    'https://api.sanity.io/v2021-06-07/users/me',
  ])
  const lines = def.stdout.split('\n')
  assert.match(lines.find((l) => l.includes(' b ')), /YES: Active \(Robot\)/)
  assert.match(lines.find((l) => l.includes(' a ')), /no \(revoked or invalid\)/)
  assert.match(lines.find((l) => l.includes(' c ')), /not checked \(use --verify\)/)
  assert.ok(lines.findIndex((l) => l.includes(' b ')) < lines.findIndex((l) => l.includes(' a ')), 'live first')
  assert.match(def.stdout, /1 live Sanity token/)

  const all = run('--verify')
  assert.ok(all.urls.includes('https://api.github.com/user'), 'all providers with --verify')

  const none = run('--no-verify')
  assert.ok(none.urls.every((u) => u.includes('.api.sanity.io/')), 'no live checks with --no-verify')
  assert.doesNotMatch(none.stdout, /LIVE\?/)
})

test('unreadable records are reported and a scan with them is not clean', () => {
  const dir = mkdtempSync(join(tmpdir(), 'scanner-'))
  const file = join(dir, 'data.ndjson')
  writeFileSync(file, JSON.stringify({_id: 'a', _type: 'post', title: 'hello world'}) + '\n{"_id": "broken", \n')
  const res = spawnSync('node', [cli, '--file', file], {encoding: 'utf8'})
  assert.equal(res.status, 2)
  assert.match(res.stderr, /1 record\(s\) were not valid JSON/)
  assert.match(res.stdout, /Incomplete scan: 1 record/)
  const json = spawnSync('node', [cli, '--file', file, '--json'], {encoding: 'utf8'})
  assert.equal(JSON.parse(json.stdout)[0].skipped, 1)
})

test('--project without --dataset scans every dataset in the project', () => {
  const dir = mkdtempSync(join(tmpdir(), 'scanner-'))
  const log = join(dir, 'log')
  writeFileSync(log, '')
  const res = spawnSync('node', ['--import', new URL('./fixtures/mock-fetch.mjs', import.meta.url).pathname, cli, '--project', 'abc123', '--json', '--no-verify'], {
    encoding: 'utf8',
    env: {...process.env, SANITY_AUTH_TOKEN: 'test-token', MOCK_DATASETS: 'production,staging', MOCK_DOCS: JSON.stringify([{_id: 'a', _type: 't', token: robot}]), MOCK_LOG: log},
  })
  assert.equal(res.status, 1, res.stderr)
  assert.deepEqual(JSON.parse(res.stdout).map((r) => [r.source, r.documents, r.findings.length]), [
    ['abc123/production', 1, 1],
    ['abc123/staging', 1, 1],
  ])
  assert.ok(!res.stdout.includes(robot), 'raw token never printed')
  assert.deepEqual(readFileSync(log, 'utf8').trim().split('\n'), [
    'https://abc123.api.sanity.io/v2021-06-07/datasets',
    'https://abc123.api.sanity.io/v2021-06-07/data/export/production',
    'https://abc123.api.sanity.io/v2021-06-07/data/export/staging',
  ])
})
