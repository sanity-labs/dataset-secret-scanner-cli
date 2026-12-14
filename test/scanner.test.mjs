import {test} from 'node:test'
import assert from 'node:assert/strict'
import {runRules} from '../dist/rules.js'
import {scanDocument} from '../dist/scanner.js'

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
  assert.deepEqual(ruleIds('"ASIAQ7HQ2RX1KM3ZBAIZ"'), ['aws-temporary-access-key'])
  assert.deepEqual(ruleIds(`GOOGLE_API_KEY=AIza${'b'.repeat(35)}`), ['gcp-api-key'])
})

test('PostgreSQL URLs match with either scheme', () => {
  assert.deepEqual(ruleIds('DATABASE_URL=postgres://app:hunter22@db.example.com:5432/app'), ['postgresql-uri'])
  assert.deepEqual(ruleIds('postgresql://app:hunter22@db.example.com:5432/app'), ['postgresql-uri'])
})

test('shannonEntropy scores repetition low and randomness high', async () => {
  const {shannonEntropy} = await import('../dist/entropy.js')
  assert.equal(shannonEntropy('aaaaaaaa'), 0)
  assert.equal(shannonEntropy('abcd'), 2)
})

test('entropy flags random values only in secret-named fields', async () => {
  const {highEntropyCandidate} = await import('../dist/entropy.js')
  const key = 'q7Ld9xKp2VmZ4tRb8NwY3cHf6JsG'
  const hex = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b'
  assert.equal(highEntropyCandidate(key, 'settings.apiKey'), key)
  assert.equal(highEntropyCandidate(`Bearer ${key}`, 'integrations[0].authToken'), key)
  assert.equal(highEntropyCandidate(hex, 'webhook.signing_key'), hex)
  assert.equal(highEntropyCandidate(key, 'body[2].title'), undefined, 'field name does not suggest a secret')
  for (const value of ['<YOUR_API_KEY>', 'your-api-key-goes-here-123', 'xxxxxxxxxxxxxxxxxxxxxxxx1', 'risk-management-for-small-business-owners', '550e8400-e29b-41d4-a716-446655440000', 'a short token 123']) {
    assert.equal(highEntropyCandidate(value, 'token'), undefined, value)
  }
})

test('entropy is off unless asked for, and never doubles up on rule matches', () => {
  const doc = {_id: 'd', _type: 't', apiKey: 'q7Ld9xKp2VmZ4tRb8NwY3cHf6JsG', token: robot}
  assert.deepEqual(scanDocument(doc).map((f) => f.ruleId), ['sanity-robot-token'])
  assert.deepEqual(scanDocument(doc, {entropy: true}).map((f) => f.ruleId).sort(), ['high-entropy', 'sanity-robot-token'])
})

test('sanity scope leaves other providers unchecked', async () => {
  const {verifyFindings} = await import('../dist/verify.js')
  const findings = scanDocument({_id: 'd', _type: 't', gh: 'ghp_' + 'a1B2c3D4e5'.repeat(4).slice(0, 36)})
  await verifyFindings(findings, 'sanity')
  assert.equal(findings[0].ruleId, 'github-pat')
  assert.equal(findings[0].verified, 'skipped')
})

test('presigned URLs are not access key leaks, encoded or not', () => {
  const key = 'ASIAQ7HQ2RX1KM3ZBAIZ'
  const urls = [
    `https://b.s3.amazonaws.com/a.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=${key}%2F20231010%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20231010T000000Z&X-Amz-Expires=300`,
    `https://b.s3.amazonaws.com/a.pdf?X-Amz-Credential=${key}/20231010/us-east-1/s3/aws4_request&X-Amz-Signature=abc`,
    `https://b.s3.amazonaws.com/a.pdf?AWSAccessKeyId=AKIAQ7HQ2RX1KM3ZBAIZ&Expires=1700000000&Signature=abc`,
  ]
  for (const url of urls) assert.deepEqual(ruleIds(url), [], url.slice(40, 90))
})

test('a key followed by / matches the same as one followed by %2F', () => {
  assert.deepEqual(ruleIds('key: AKIAQ7HQ2RX1KM3ZBAIZ/rest'), ['aws-access-key'])
  assert.deepEqual(ruleIds('key: AKIAQ7HQ2RX1KM3ZBAIZ%2Frest'), ['aws-access-key'])
  assert.deepEqual(ruleIds('akiaq7hq2rx1km3zbaiz is lowercase'), [])
})

test('temporary keys are medium alone and critical next to a session token', () => {
  const alone = scanDocument({_id: 'd', _type: 't', env: 'AWS_ACCESS_KEY_ID=ASIAQ7HQ2RX1KM3ZBAIZ'})
  assert.deepEqual(alone.map((f) => [f.ruleId, f.severity]), [['aws-temporary-access-key', 'medium']])
  const token = 'IQoJb3JpZ2luX2VjE' + 'aB3dE5gH7j/+'.repeat(12)
  const paired = scanDocument({_id: 'd', _type: 't', env: `AWS_ACCESS_KEY_ID=ASIAQ7HQ2RX1KM3ZBAIZ\nAWS_SESSION_TOKEN=${token}`})
  assert.deepEqual(paired.map((f) => [f.ruleId, f.severity]).sort(), [['aws-session-token', 'medium'], ['aws-temporary-access-key', 'critical']])
})

test('temporary keys are only checked with their session token, which is signed and sent', async () => {
  const {verifyFindings} = await import('../dist/verify.js')
  const secret = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
  const token = 'IQoJb3JpZ2luX2VjE' + 'aB3dE5gH7j/+'.repeat(12)
  const requests = []
  const realFetch = globalThis.fetch
  globalThis.fetch = async (url, init) => { requests.push(init.headers); return new Response('<Error>InvalidClientTokenId</Error>', {status: 403}) }
  try {
    const noToken = scanDocument({_id: 'd', _type: 't', env: `ASIAQ7HQ2RX1KM3ZBAIZ aws_secret_access_key = ${secret}`})
    await verifyFindings(noToken)
    assert.equal(noToken.find((f) => f.ruleId === 'aws-temporary-access-key').verified, 'skipped')
    assert.equal(requests.length, 0)

    const withToken = scanDocument({_id: 'd', _type: 't', env: `ASIAQ7HQ2RX1KM3ZBAIZ aws_secret_access_key = ${secret} aws_session_token = ${token}`})
    await verifyFindings(withToken)
    assert.equal(requests.length, 1)
    assert.equal(requests[0]['X-Amz-Security-Token'], token)
    assert.match(requests[0].Authorization, /SignedHeaders=content-type;host;x-amz-date;x-amz-security-token/)
    assert.equal(withToken.find((f) => f.ruleId === 'aws-temporary-access-key').verified, 'invalid')
  } finally {
    globalThis.fetch = realFetch
  }
})

test('generic assignments skip placeholders and prose but keep real-looking values', () => {
  for (const value of ['api_key = "<YOUR_API_KEY>"', 'password: "password"', 'apiKey: "your-api-key-here"', 'secret = "diet Dr.Pepper"',
    'API_KEY="${API_KEY}"', 'password = "********"', 'secret: "process.env.SECRET"', 'password = "changeme123"',
    'api_key = "YOUR_API_KEY"', 'secret = "replace_me"', 'token: "xxxx-xxxx-xxxx"', 'password = "[REDACTED]"']) {
    assert.deepEqual(ruleIds(value), [], value)
  }
  assert.deepEqual(ruleIds('password = "Xk9#mP2vL7qR"'), ['generic-secret-assignment'])
  for (const value of ['password = "Yours2024!xK"', 'secret: "insertCoin9x8y7z"', 'password: "Replace#2Q9x"', 'password = "myDog$Example7"']) {
    assert.deepEqual(ruleIds(value), ['generic-secret-assignment'], value)
  }
  assert.deepEqual(ruleIds('api_key: "3f9a8c7b6d5e4f3a2b1c"'), ['generic-secret-assignment'])
})

test('maskSecret shows at most four characters at each end', async () => {
  const {maskSecret} = await import('../dist/rules.js')
  assert.equal(maskSecret('abc'), '***')
  assert.equal(maskSecret('abcdefghij'), 'ab****ij')
  assert.equal(maskSecret('abcdefghijklmnop'), 'abcd****mnop')
})
