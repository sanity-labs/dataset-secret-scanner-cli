import {test} from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync, spawnSync} from 'node:child_process'
import {mkdtempSync, mkdirSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'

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
