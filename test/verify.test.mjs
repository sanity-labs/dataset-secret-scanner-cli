import {afterEach, test} from 'node:test'
import assert from 'node:assert/strict'
import {scanDocument} from '../dist/scanner.js'
import {verifyFindings} from '../dist/verify.js'

const realFetch = globalThis.fetch
afterEach(() => {
  globalThis.fetch = realFetch
})

// Results are cached per secret, so every check uses a value no earlier test has seen.
let counter = 0
const filler = 'aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA'.repeat(10)
const unique = (length) => String(++counter).padStart(6, '0') + filler.slice(0, length - 6)

const secrets = {
  sanity: () => 'sk' + unique(178),
  github: () => 'ghp_' + unique(36),
  stripe: () => 'sk_live_' + unique(32),
  slack: () => `xoxb-1234567890-${unique(24)}`,
  openai: () => `sk-proj-${unique(30)}T3BlbkFJ${filler.slice(0, 30)}`,
  anthropic: () => `sk-ant-api03-${unique(90)}`,
  sendgrid: () => `SG.${unique(22)}.${filler.slice(0, 43)}`,
}

/** Scans one value, answers the provider call with `respond`, and returns the finding and requests made. */
async function check(value, respond) {
  const requests = []
  globalThis.fetch = async (url, init) => {
    requests.push({url: String(url), headers: init.headers})
    return respond()
  }
  const findings = scanDocument({_id: 'doc', _type: 'test', value})
  assert.equal(findings.length, 1, `expected one finding for ${value.slice(0, 12)}`)
  await verifyFindings(findings)
  return {finding: findings[0], requests}
}

const json = (body, status = 200) => () => Response.json(body, {status})
const status = (code) => () => new Response('{}', {status: code})
const networkError = () => () => Promise.reject(new TypeError('fetch failed'))

const cases = [
  ['sanity', json({name: 'Robot'}), 'verified', 'Active (Robot)'],
  ['sanity', json({email: 'dev@example.com'}), 'verified', 'Active (dev@example.com)'],
  ['sanity', status(401), 'invalid'],
  ['sanity', status(500), 'error'],
  ['github', json({login: 'octocat'}), 'verified', 'Active (octocat)'],
  ['github', status(401), 'invalid'],
  ['github', status(403), 'error'],
  ['stripe', status(200), 'verified', 'Active Stripe key'],
  ['stripe', status(403), 'verified', 'Active Stripe key'],
  ['stripe', status(401), 'invalid'],
  ['stripe', status(500), 'error'],
  ['slack', json({ok: true, team: 'Acme'}), 'verified', 'Active (Acme)'],
  ['slack', json({ok: false, error: 'invalid_auth'}), 'invalid', 'invalid_auth'],
  ['slack', status(500), 'error'],
  ['openai', status(200), 'verified', 'Active OpenAI key'],
  ['openai', status(429), 'verified', 'Active OpenAI key'],
  ['openai', status(401), 'invalid'],
  ['openai', status(500), 'error'],
  ['anthropic', status(200), 'verified', 'Active Anthropic key'],
  ['anthropic', status(429), 'verified', 'Active Anthropic key'],
  ['anthropic', status(401), 'invalid'],
  ['sendgrid', status(200), 'verified', 'Active SendGrid key'],
  ['sendgrid', status(401), 'invalid'],
  ['sendgrid', status(403), 'invalid'],
  ['sendgrid', status(500), 'error'],
]

for (const [provider, respond, expected, details] of cases) {
  test(`${provider}: ${respond.name || 'response'} -> ${expected}${details ? ` (${details})` : ''}`, async () => {
    const {finding} = await check(secrets[provider](), respond)
    assert.equal(finding.verified, expected)
    if (details) assert.equal(finding.verificationDetails, details)
  })
}

test('network errors and timeouts are "error", never "invalid"', async () => {
  for (const provider of Object.keys(secrets)) {
    const {finding} = await check(secrets[provider](), networkError())
    assert.equal(finding.verified, 'error', provider)
  }
})

test('each provider is called at its own endpoint with the secret in the right header', async () => {
  const expected = {
    sanity: ['https://api.sanity.io/v2021-06-07/users/me', 'Authorization'],
    github: ['https://api.github.com/user', 'Authorization'],
    stripe: ['https://api.stripe.com/v1/charges?limit=1', 'Authorization'],
    slack: ['https://slack.com/api/auth.test', 'Authorization'],
    openai: ['https://api.openai.com/v1/models', 'Authorization'],
    anthropic: ['https://api.anthropic.com/v1/models', 'x-api-key'],
    sendgrid: ['https://api.sendgrid.com/v3/scopes', 'Authorization'],
  }
  for (const [provider, [url, header]] of Object.entries(expected)) {
    const secret = secrets[provider]()
    const {requests} = await check(secret, status(401))
    assert.equal(requests.length, 1, provider)
    assert.equal(requests[0].url, url, provider)
    assert.ok(requests[0].headers[header].endsWith(secret), `${provider} sends the secret in ${header}`)
  }
})

test('the same secret in many documents is checked once', async () => {
  const secret = secrets.github()
  let calls = 0
  globalThis.fetch = async () => {
    calls++
    return Response.json({login: 'octocat'})
  }
  for (let i = 0; i < 5; i++) {
    const findings = scanDocument({_id: `doc-${i}`, _type: 'test', value: secret})
    await verifyFindings(findings)
    assert.equal(findings[0].verified, 'verified')
  }
  assert.equal(calls, 1)
})

test('findings without a live check are left untouched', async () => {
  globalThis.fetch = async () => assert.fail('no provider should be called')
  const findings = scanDocument({_id: 'doc', _type: 'test', db: 'postgresql://admin:hunter22@db.example.com:5432/app'})
  await verifyFindings(findings)
  assert.equal(findings[0].verified, 'skipped')
})
