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
