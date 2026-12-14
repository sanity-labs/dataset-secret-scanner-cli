import {afterEach, test} from 'node:test'
import assert from 'node:assert/strict'
import {mkdirSync, mkdtempSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {gzipSync} from 'node:zlib'
import {exportLines, fileLines, listDatasets, resolveToken} from '../dist/sources.js'

const realFetch = globalThis.fetch
// Restored key by key: replacing process.env with a copy would stop changes reaching the real environment.
const ENV_KEYS = ['HOME', 'SANITY_AUTH_TOKEN', 'SANITY_API_HOST']
const realEnv = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]))
afterEach(() => {
  globalThis.fetch = realFetch
  for (const k of ENV_KEYS) {
    if (realEnv[k] === undefined) delete process.env[k]
    else process.env[k] = realEnv[k]
  }
})

const collect = async (lines) => {
  const out = []
  for await (const line of lines) out.push(line)
  return out
}

function stubFetch(respond) {
  const requests = []
  globalThis.fetch = async (url, init = {}) => {
    requests.push({url: String(url), headers: init.headers ?? {}})
    return respond()
  }
  return requests
}

// ---- Sanity API ----

test('listDatasets returns dataset names and sends the token', async () => {
  const requests = stubFetch(() => Response.json([{name: 'production'}, {name: 'staging'}]))
  assert.deepEqual(await listDatasets('abc123', 'tok'), ['production', 'staging'])
  assert.equal(requests[0].url, 'https://abc123.api.sanity.io/v2021-06-07/datasets')
  assert.equal(requests[0].headers.Authorization, 'Bearer tok')
})

test('SANITY_API_HOST points requests at another API host', async () => {
  process.env.SANITY_API_HOST = 'api.sanity.work'
  const requests = stubFetch(() => Response.json([]))
  await listDatasets('abc123', 'tok')
  assert.equal(requests[0].url, 'https://abc123.api.sanity.work/v2021-06-07/datasets')
})

test('exportLines streams one line per document', async () => {
  stubFetch(() => new Response('{"_id":"a"}\n{"_id":"b"}\n\n{"_id":"c"}'))
  assert.deepEqual(await collect(exportLines('abc123', 'production', 'tok')), ['{"_id":"a"}', '{"_id":"b"}', '{"_id":"c"}'])
})

test('anonymous exports send no Authorization header', async () => {
  const requests = stubFetch(() => new Response(''))
  await collect(exportLines('abc123', 'production'))
  assert.equal(requests[0].headers.Authorization, undefined)
})

const errorCases = [
  ['an expired token', 401, '{"message":"Session not found","errorCode":"SIO-401-ANF"}', 'tok', /expired or invalid.*sanity login/],
  ['a token without project access', 401, '{"error":{"description":"project user not found"}}', 'tok', /no access to .*\(401\)/],
  ['a forbidden request', 403, '{}', 'tok', /no access to .*\(403\)/],
  ['a missing dataset', 404, '{"error":"Dataset not found"}', 'tok', /failed: 404 .*Dataset not found/],
  ['an anonymous request to a private API', 401, '{}', undefined, /needs a token \(401\)/],
]

for (const [label, code, body, token, message] of errorCases) {
  test(`clear error for ${label}`, async () => {
    stubFetch(() => new Response(body, {status: code}))
    await assert.rejects(collect(exportLines('abc123', 'production', token)), message)
  })
}

// ---- Token resolution ----

test('resolveToken prefers SANITY_AUTH_TOKEN, then the sanity login session', () => {
  const home = mkdtempSync(join(tmpdir(), 'home-'))
  mkdirSync(join(home, '.config', 'sanity'), {recursive: true})
  writeFileSync(join(home, '.config', 'sanity', 'config.json'), JSON.stringify({authToken: 'from-login'}))
  process.env.HOME = home
  // Never print what resolveToken returns: if HOME is not honoured it is a real credential.
  const is = (expected, label) => assert.ok(resolveToken() === expected, label)

  process.env.SANITY_AUTH_TOKEN = 'from-env'
  is('from-env', 'SANITY_AUTH_TOKEN wins')
  delete process.env.SANITY_AUTH_TOKEN
  is('from-login', 'falls back to the sanity login config under HOME')

  process.env.HOME = mkdtempSync(join(tmpdir(), 'empty-home-'))
  is(undefined, 'no token when neither is set')
})

// ---- Export files ----

/** A tar header. Only the fields the reader uses need to be right, but the checksum is filled in anyway. */
function header(name, size, type = '0', prefix = '') {
  const h = Buffer.alloc(512)
  h.write(name, 0, 100)
  h.write('0000644\0', 100)
  h.write(size.toString(8).padStart(11, '0') + '\0', 124)
  h.write(type, 156)
  h.write('ustar\u000000', 257)
  h.write(prefix, 345, 155)
  h.write(' '.repeat(8), 148)
  const sum = h.reduce((a, b) => a + b, 0)
  h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148)
  return h
}

function entry(name, body, {type, prefix} = {}) {
  const data = Buffer.from(body)
  return Buffer.concat([header(name, data.length, type, prefix), data, Buffer.alloc((512 - (data.length % 512)) % 512)])
}

function paxPath(path) {
  const record = (len) => `${len} path=${path}\n`
  let len = record(0).length
  while (record(len).length !== len) len = record(len).length
  return record(len)
}

function archive(entries) {
  const dir = mkdtempSync(join(tmpdir(), 'tar-'))
  const path = join(dir, 'export.tar.gz')
  writeFileSync(path, gzipSync(Buffer.concat([...entries, Buffer.alloc(1024)])))
  return path
}

const ndjson = '{"_id":"a","_type":"post"}\n{"_id":"b","_type":"post"}\n'
const longDir = 'production-export-' + 'x'.repeat(120)

const archiveCases = [
  ['a plain ustar archive', [entry('export/data.ndjson', ndjson)]],
  ['a ustar prefix field', [entry('data.ndjson', ndjson, {prefix: 'production-export-2026'})]],
  ['a PAX long name', [entry('PaxHeader/data', paxPath(`${longDir}/data.ndjson`), {type: 'x'}), entry('truncated', ndjson)]],
  ['a GNU long name', [entry('././@LongLink', `${longDir}/data.ndjson\0`, {type: 'L'}), entry('truncated', ndjson)]],
  ['assets before the data, including one larger than a block', [
    entry('export/images/a.png', Buffer.alloc(70_000, 7)),
    entry('export/assets.json', '{}'),
    entry('export/data.ndjson', ndjson),
  ]],
  ['a macOS ._data.ndjson resource file before the real one', [entry('export/._data.ndjson', 'not json'), entry('export/data.ndjson', ndjson)]],
]

for (const [label, entries] of archiveCases) {
  test(`reads data.ndjson from ${label}`, async () => {
    assert.deepEqual(await collect(fileLines(archive(entries))), ['{"_id":"a","_type":"post"}', '{"_id":"b","_type":"post"}'])
  })
}

test('an archive without data.ndjson is an error', async () => {
  await assert.rejects(collect(fileLines(archive([entry('export/assets.json', '{}')]))), /No data.ndjson/)
})

test('plain NDJSON files handle CRLF line endings and characters split across read chunks', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ndjson-'))
  const path = join(dir, 'data.ndjson')
  // Places a 4-byte emoji across the 64 KiB boundary where the file stream splits chunks.
  const pad = 'a'.repeat(65_536 - '{"_id":"a","title":"'.length - 2)
  writeFileSync(path, `{"_id":"a","title":"${pad}🔑"}\r\n{"_id":"b"}\r\n`)
  const lines = await collect(fileLines(path))
  assert.equal(lines.length, 2)
  assert.ok(JSON.parse(lines[0]).title.endsWith('🔑'))
  assert.equal(JSON.parse(lines[1])._id, 'b')
})
