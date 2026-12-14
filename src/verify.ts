import {createHash, createHmac} from 'node:crypto'
import type {Finding, VerificationStatus} from './types.js'

/** `sanity` checks only Sanity tokens, which go back to Sanity; `all` also calls third-party providers. */
export type VerifyScope = 'sanity' | 'all'

interface VerifyResult {
  status: VerificationStatus
  details?: string
}

type Verifier = (secret: string) => Promise<VerifyResult>

// A provider that never answers would otherwise stall the whole scan.
const VERIFY_TIMEOUT_MS = 10_000

/** Calls a provider with the secret. Network errors and timeouts count as `error`, never `invalid`. */
function httpCheck(url: string, headers: (secret: string) => Record<string, string>, read: (res: Response) => Promise<VerifyResult>): Verifier {
  return async (secret) => {
    try {
      return await read(await fetch(url, {headers: headers(secret), signal: AbortSignal.timeout(VERIFY_TIMEOUT_MS)}))
    } catch {
      return {status: 'error'}
    }
  }
}

const bearer = (secret: string) => ({Authorization: `Bearer ${secret}`})

function byStatus(live: number[], dead: number[], details: string) {
  return async (res: Response): Promise<VerifyResult> =>
    live.includes(res.status) ? {status: 'verified', details} : dead.includes(res.status) ? {status: 'invalid'} : {status: 'error'}
}

const sanity = httpCheck('https://api.sanity.io/v2021-06-07/users/me', bearer, async (res) => {
  if (res.status === 401) return {status: 'invalid'}
  if (res.status !== 200) return {status: 'error'}
  const user = (await res.json()) as {name?: string; email?: string}
  return {status: 'verified', details: `Active (${user.name || user.email || 'unknown user'})`}
})

const github = httpCheck('https://api.github.com/user', (s) => ({...bearer(s), 'User-Agent': 'sanity-scanner'}), async (res) => {
  if (res.status === 401) return {status: 'invalid'}
  if (res.status !== 200) return {status: 'error'}
  const user = (await res.json()) as {login?: string}
  return {status: 'verified', details: `Active (${user.login})`}
})

const slack = httpCheck('https://slack.com/api/auth.test', bearer, async (res) => {
  if (res.status !== 200) return {status: 'error'}
  const body = (await res.json()) as {ok?: boolean; team?: string; error?: string}
  return body.ok ? {status: 'verified', details: `Active (${body.team})`} : {status: 'invalid', details: body.error}
})

// A 403 from Stripe is a restricted key without access to charges: still live.
const stripe = httpCheck('https://api.stripe.com/v1/charges?limit=1', bearer, byStatus([200, 403], [401], 'Active Stripe key'))
// A 429 means the key worked but is rate limited.
const openai = httpCheck('https://api.openai.com/v1/models', bearer, byStatus([200, 429], [401], 'Active OpenAI key'))
const anthropic = httpCheck(
  'https://api.anthropic.com/v1/models',
  (s) => ({'x-api-key': s, 'anthropic-version': '2023-06-01'}),
  byStatus([200, 429], [401], 'Active Anthropic key'),
)
const sendgrid = httpCheck('https://api.sendgrid.com/v3/scopes', bearer, byStatus([200], [401, 403], 'Active SendGrid key'))

const verifiers = new Map<string, Verifier>([
  ['sanity-robot-token', sanity], ['sanity-user-token', sanity], ['sanity-3p-token', sanity],
  ['stripe-live-secret', stripe], ['stripe-live-restricted', stripe],
  ['github-pat', github], ['github-oauth', github], ['github-app-token', github], ['github-fine-grained-pat', github],
  ['slack-token', slack],
  ['openai-key', openai],
  ['anthropic-key', anthropic],
  ['sendgrid-key', sendgrid],
])

const sha256 = (data: string) => createHash('sha256').update(data).digest('hex')
const hmac = (key: Buffer | string, data: string) => createHmac('sha256', key).update(data).digest()

/** Calls STS GetCallerIdentity, signed with AWS Signature Version 4. Temporary keys need their session token. */
export async function verifyAws(accessKeyId: string, secretAccessKey: string, sessionToken?: string): Promise<VerifyResult> {
  const host = 'sts.amazonaws.com'
  const body = 'Action=GetCallerIdentity&Version=2011-06-15'
  const amzDate = new Date().toISOString().replace(/[:-]|\.\d{3}/g, '')
  const dateStamp = amzDate.slice(0, 8)
  const scope = `${dateStamp}/us-east-1/sts/aws4_request`

  const headers: Record<string, string> = {'content-type': 'application/x-www-form-urlencoded', host, 'x-amz-date': amzDate}
  if (sessionToken) headers['x-amz-security-token'] = sessionToken
  const signedHeaders = Object.keys(headers).join(';')
  const canonicalHeaders = Object.entries(headers).map(([k, v]) => `${k}:${v}\n`).join('')
  const canonicalRequest = ['POST', '/', '', canonicalHeaders, signedHeaders, sha256(body)].join('\n')
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256(canonicalRequest)].join('\n')
  const signingKey = hmac(hmac(hmac(hmac(`AWS4${secretAccessKey}`, dateStamp), 'us-east-1'), 'sts'), 'aws4_request')
  const signature = createHmac('sha256', signingKey).update(stringToSign).digest('hex')

  try {
    const res = await fetch(`https://${host}`, {
      method: 'POST',
      signal: AbortSignal.timeout(VERIFY_TIMEOUT_MS),
      headers: {
        'Content-Type': headers['content-type'],
        'X-Amz-Date': amzDate,
        ...(sessionToken ? {'X-Amz-Security-Token': sessionToken} : {}),
        Authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
      },
      body,
    })
    const text = await res.text()
    if (res.status === 200) {
      const account = text.match(/<Account>([^<]+)<\/Account>/)?.[1] ?? 'unknown'
      const arn = text.match(/<Arn>([^<]+)<\/Arn>/)?.[1] ?? 'unknown'
      return {status: 'verified', details: `Active (account: ${account}, arn: ${arn})`}
    }
    if (res.status === 403 && /InvalidClientTokenId|SignatureDoesNotMatch/.test(text)) return {status: 'invalid', details: 'Invalid AWS credentials'}
    return {status: 'error', details: `Status ${res.status}`}
  } catch {
    return {status: 'error', details: 'Verification failed'}
  }
}

export function isSanityRule(ruleId: string): boolean {
  return ruleId.startsWith('sanity-')
}

export function hasLiveCheck(ruleId: string): boolean {
  return verifiers.has(ruleId) || ruleId.startsWith('aws-')
}

// One check per distinct secret, however many documents repeat it.
const verifyCache = new Map<string, Promise<VerifyResult>>()

function apply(f: Finding, result: VerifyResult): void {
  f.verified = result.status
  f.verificationDetails = result.details
}

/** Checks one document's findings in place. AWS keys are checked as a pair with their secret key. */
export async function verifyFindings(findings: Finding[], scope: VerifyScope = 'all'): Promise<void> {
  for (const f of findings) {
    if (scope === 'sanity' && !isSanityRule(f.ruleId)) continue

    if (f.ruleId === 'aws-access-key' || f.ruleId === 'aws-temporary-access-key') {
      const temporary = f.ruleId === 'aws-temporary-access-key'
      const secretKey = findings.find((sf) => sf.ruleId === 'aws-secret-key')
      const secret = secretKey?.matchedValue.match(/[A-Za-z0-9/+=]{40}/)?.[0]
      const sessionToken = findings.find((sf) => sf.ruleId === 'aws-session-token')?.matchedValue.match(/[A-Za-z0-9/+=]{100,}/)?.[0]
      // Without its session token a temporary key always fails, which says nothing about whether it is live.
      if (!secretKey || !secret || (temporary && !sessionToken)) continue
      const result = await verifyAws(f.matchedValue, secret, temporary ? sessionToken : undefined)
      apply(f, result)
      if (result.status === 'verified') apply(secretKey, result)
      continue
    }

    const verifier = verifiers.get(f.ruleId)
    if (!verifier) continue
    const key = `${f.ruleId}:${f.matchedValue}`
    if (!verifyCache.has(key)) verifyCache.set(key, verifier(f.matchedValue))
    apply(f, await verifyCache.get(key)!)
  }
}
