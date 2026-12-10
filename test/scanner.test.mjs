import {test} from 'node:test'
import assert from 'node:assert/strict'
import {runRules, scanDocument} from '../dist/scanner.js'

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
const fakeToken = (length) => 'sk' + Array.from({length: length - 2}, (_, i) => ALNUM[(i * 7 + 3) % ALNUM.length]).join('')

const robot = fakeToken(180)
const ruleIds = (value) => runRules(value).map((r) => r.rule.id)

test('robot token is detected in common contexts', () => {
  const contexts = [
    robot,
    `SANITY_API_TOKEN=${robot}`,
    `{"token":"${robot}"}`,
    `Authorization: Bearer ${robot}`,
    `https://example.com/api?token=${robot}&x=1`,
    `https://example.com/api?token%3D${robot}`,
    `const token = '${robot}'`,
    `line one\\n${robot}`,
    `token:${robot}.`,
  ]
  for (const value of contexts) {
    const matches = runRules(value).filter((r) => r.rule.id === 'sanity-robot-token')
    assert.equal(matches.length, 1, value.slice(0, 40))
    assert.equal(matches[0].match, robot)
  }
})

test('robot token is not reported as another Sanity token type', () => {
  assert.deepEqual(ruleIds(robot), ['sanity-robot-token'])
})

test('wrong-length sk strings are not robot tokens', () => {
  assert.ok(!ruleIds(fakeToken(179)).includes('sanity-robot-token'))
  assert.ok(!ruleIds(fakeToken(181)).includes('sanity-robot-token'))
  assert.ok(!ruleIds(`${robot}x`).includes('sanity-robot-token'))
})

test('user tokens are detected separately', () => {
  assert.deepEqual(ruleIds(fakeToken(81)), ['sanity-user-token'])
})

test('scanDocument reports path, document and masked value', () => {
  const doc = {_id: 'drafts.settings', _type: 'siteSettings', integrations: [{_key: 'a', config: {token: robot}}]}
  const [finding] = scanDocument(doc)
  assert.equal(finding.ruleId, 'sanity-robot-token')
  assert.equal(finding.documentId, 'drafts.settings')
  assert.equal(finding.fieldPath, 'integrations[0].config.token')
  assert.equal(finding.maskedValue, `${robot.slice(0, 4)}****${robot.slice(-4)}`)
})

test('slugs and prose do not match provider key rules', () => {
  const slugs = [
    'risk-management-for-small-business-owners',
    'task-ant-colony-behaviour-explained-here-today',
    'xoxo-gossip-girl-season-recap-2026',
    'article-news-usa-business-desk-reporter-a-004',
  ]
  for (const slug of slugs) assert.deepEqual(ruleIds(slug), [], slug)
})

test('real-format provider keys still match', () => {
  const a = (n) => 'aB3dE5gH7j'.repeat(Math.ceil(n / 10)).slice(0, n)
  assert.deepEqual(ruleIds(`OPENAI_API_KEY=sk-proj-${a(74)}T3BlbkFJ${a(74)}`), ['openai-key'])
  assert.deepEqual(ruleIds(`sk-${a(20)}T3BlbkFJ${a(20)}`), ['openai-key'])
  assert.deepEqual(ruleIds(`key: sk-ant-api03-${a(93)}AA`), ['anthropic-key'])
  assert.deepEqual(ruleIds(`xoxb-1234567890-1234567890123-${a(24)}`), ['slack-token'])
})

test('AWS and GCP rules ignore base64 blobs and non-secret AWS IDs', () => {
  const blob = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkAIDAQ7HQ2RX1KM3ZBAIZaGHIjKLmNoPqRsTuVwXyZ0' +
    'AIDAQ7HQ2RX1KM3ZBA' + 'AKIAQ7HQ2RX1KM3ZBAIZ' + 'AIza' + 'a'.repeat(35) + 'ABCD+/xyz='
  assert.deepEqual(ruleIds(`<img src="data-${blob}">`), [])
  assert.deepEqual(ruleIds('user id AIDAQ7HQ2RX1KM3ZBAIZ'), [])
})

test('AWS access keys and GCP API keys still match in config-like text', () => {
  assert.deepEqual(ruleIds('aws_access_key_id = AKIAQ7HQ2RX1KM3ZBAIZ'), ['aws-access-key'])
  assert.deepEqual(ruleIds('"ASIAQ7HQ2RX1KM3ZBAIZ"'), ['aws-access-key'])
  assert.deepEqual(ruleIds(`GOOGLE_API_KEY=AIza${'b'.repeat(35)}`), ['gcp-api-key'])
})

test('PostgreSQL URLs match with either scheme', () => {
  assert.deepEqual(ruleIds('DATABASE_URL=postgres://app:hunter22@db.example.com:5432/app'), ['postgresql-uri'])
  assert.deepEqual(ruleIds('postgresql://app:hunter22@db.example.com:5432/app'), ['postgresql-uri'])
})
