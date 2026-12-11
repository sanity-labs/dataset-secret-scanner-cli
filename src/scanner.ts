/**
 * Core secret scanning engine.
 *
 * Contains detection rules, document walker, masking, and verification.
 * Used by the CLI in ./cli.ts.
 *
 * @module
 */

import {createHmac, createHash} from 'node:crypto'

// ============================================================
// Types
// ============================================================

export type Severity = 'critical' | 'high' | 'medium' | 'low'
export type VerificationStatus = 'verified' | 'invalid' | 'error' | 'skipped'

export interface DetectionRule {
  id: string
  name: string
  pattern: RegExp
  severity: Severity
  /** Drop matches whose first capture group is a placeholder such as `<YOUR_API_KEY>`. */
  skipPlaceholders?: boolean
}

export interface Finding {
  ruleId: string
  ruleName: string
  severity: Severity
  documentId: string
  documentType: string
  fieldPath: string
  matchedValue: string
  maskedValue: string
  verified: VerificationStatus
  verificationDetails?: string
}

export interface ExtractedString {
  value: string
  path: string
}

// ============================================================
// Document Walker
// ============================================================

const SYSTEM_FIELDS = new Set([
  '_id', '_type', '_rev', '_createdAt', '_updatedAt',
  '_key', '_ref', '_dataset', '_projectId', '_strengthenOnPublish', '_weak',
])
const SKIP_FIELDS = new Set(['lqip', 'blurHash', 'sha1hash', 'assetId'])
const SKIP_PATH_PATTERNS = [/^metadata\.palette\b/, /^metadata\.dimensions\b/, /^metadata\.exif\b/]

export function extractStrings(obj: Record<string, unknown>): ExtractedString[] {
  const results: ExtractedString[] = []
  walk(obj, '', results)
  return results
}

function walk(value: unknown, path: string, results: ExtractedString[]): void {
  if (value === null || value === undefined) return
  if (typeof value === 'string') {
    if (value.length >= 8 && !value.startsWith('data:')) results.push({value, path})
    return
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) walk(value[i], `${path}[${i}]`, results)
    return
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>
    for (const key of Object.keys(obj)) {
      if (SYSTEM_FIELDS.has(key) || SKIP_FIELDS.has(key)) continue
      const childPath = path ? `${path}.${key}` : key
      if (SKIP_PATH_PATTERNS.some((p) => p.test(childPath))) continue
      walk(obj[key], childPath, results)
    }
  }
}

// ============================================================
// Detection Rules
// ============================================================

export const rules: DetectionRule[] = [
  // Only AKIA (long-term) and ASIA (temporary) are access keys; AIDA, AROA and similar are
  // non-secret user and role IDs. Boundaries keep matches out of base64 blobs.
  // Presigned URLs carry a key ID next to a time-limited signature, never the secret key.
  {id: 'aws-access-key', name: 'AWS Access Key ID', pattern: /(?<![A-Za-z0-9+/])(?<!X-Amz-Credential=|x-amz-credential=|AWSAccessKeyId=)AKIA[A-Z0-9]{16}(?![A-Za-z0-9])/, severity: 'critical'},
  // Temporary (STS) keys expire within hours and only work with a session token.
  {id: 'aws-temporary-access-key', name: 'AWS Temporary Access Key ID', pattern: /(?<![A-Za-z0-9+/])(?<!X-Amz-Credential=|x-amz-credential=|AWSAccessKeyId=)ASIA[A-Z0-9]{16}(?![A-Za-z0-9])/, severity: 'medium'},
  {id: 'aws-session-token', name: 'AWS Session Token', pattern: /(?:aws_session_token|aws_security_token)['"]?\s*[=:]\s*['"]?[A-Za-z0-9/+=]{100,}/i, severity: 'medium'},
  {id: 'aws-secret-key', name: 'AWS Secret Access Key', pattern: /(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY|aws_secret)\s*[=:]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/i, severity: 'critical'},
  {id: 'stripe-live-secret', name: 'Stripe Live Secret Key', pattern: /sk_live_[0-9a-zA-Z]{24,99}/, severity: 'critical'},
  {id: 'stripe-live-restricted', name: 'Stripe Live Restricted Key', pattern: /rk_live_[0-9a-zA-Z]{24,99}/, severity: 'high'},
  {id: 'github-pat', name: 'GitHub Personal Access Token', pattern: /ghp_[a-zA-Z0-9]{36}/, severity: 'high'},
  {id: 'github-oauth', name: 'GitHub OAuth Access Token', pattern: /gho_[a-zA-Z0-9]{36}/, severity: 'high'},
  {id: 'github-app-token', name: 'GitHub App Token', pattern: /(?:ghu|ghs|ghr)_[a-zA-Z0-9]{36}/, severity: 'high'},
  {id: 'github-fine-grained-pat', name: 'GitHub Fine-Grained PAT', pattern: /github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}/, severity: 'high'},
  {id: 'slack-token', name: 'Slack Token', pattern: /(?<![A-Za-z0-9])xox[abeprs]-\d+-[0-9A-Za-z-]{10,}/, severity: 'high'},
  {id: 'slack-webhook', name: 'Slack Webhook URL', pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[a-zA-Z0-9]+/, severity: 'high'},
  {id: 'gcp-api-key', name: 'GCP API Key', pattern: /(?<![A-Za-z0-9+/_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9+/_-])/, severity: 'high'},
  {id: 'gcp-service-account', name: 'GCP Service Account Key', pattern: /"type"\s*:\s*"service_account"/, severity: 'critical'},
  {id: 'private-key', name: 'Private Key', pattern: /-----BEGIN\s(?:[A-Z]+\s)?PRIVATE KEY-----/, severity: 'critical'},
  {id: 'mongodb-uri', name: 'MongoDB Connection String', pattern: /mongodb(?:\+srv)?:\/\/[^\s'"]{10,}/, severity: 'critical'},
  {id: 'postgresql-uri', name: 'PostgreSQL Connection String', pattern: /postgres(?:ql)?:\/\/[^\s'"]{10,}/, severity: 'critical'},
  {id: 'mysql-uri', name: 'MySQL Connection String', pattern: /mysql:\/\/[^\s'"]{10,}/, severity: 'critical'},
  // Robot tokens are exactly 180 alphanumeric chars. No leading boundary, so tokens
  // glued to text (`%3Dsk...`, a literal `\nsk...`) still match.
  {id: 'sanity-robot-token', name: 'Sanity Robot Token', pattern: /sk[a-zA-Z0-9]{178}(?![a-zA-Z0-9])/, severity: 'critical'},
  {id: 'sanity-user-token', name: 'Sanity User Token', pattern: /\bsk[a-zA-Z0-9]{78,79}\b/, severity: 'critical'},
  {id: 'sanity-3p-token', name: 'Sanity Third-Party Token', pattern: /\b3sk[a-zA-Z0-9]{78}\b/, severity: 'high'},
  // OpenAI keys embed T3BlbkFJ (base64 of "OpenAI"), which keeps slugs like `risk-management-...` out.
  {id: 'openai-key', name: 'OpenAI API Key', pattern: /(?<![A-Za-z0-9_-])sk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}/, severity: 'high'},
  {id: 'anthropic-key', name: 'Anthropic API Key', pattern: /(?<![A-Za-z0-9_-])sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}/, severity: 'high'},
  {id: 'sendgrid-key', name: 'SendGrid API Key', pattern: /SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}/, severity: 'high'},
  {id: 'mailgun-key', name: 'Mailgun API Key', pattern: /key-[0-9a-zA-Z]{32}/, severity: 'medium'},
  {id: 'twilio-key', name: 'Twilio API Key', pattern: /SK[0-9a-fA-F]{32}/, severity: 'medium'},
  {id: 'jwt-token', name: 'JWT Token', pattern: /eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/, severity: 'medium'},
  // Values with spaces are prose ("diet Dr.Pepper"), not generated secrets.
  {id: 'generic-secret-assignment', name: 'Generic Secret Assignment', pattern: /(?:secret|password|passwd|api_key|apikey|access_token|auth_token|private_key)\s*[=:]\s*['"]([^'"\s]{8,})['"]/i, severity: 'medium', skipPlaceholders: true},
]

export function maskSecret(value: string): string {
  if (value.length < 8) return '*'.repeat(value.length)
  if (value.length < 12) return value.slice(0, 2) + '****' + value.slice(-2)
  return value.slice(0, 4) + '****' + value.slice(-4)
}

export function runRules(value: string): Array<{rule: DetectionRule; match: string}> {
  const results: Array<{rule: DetectionRule; match: string}> = []
  const seen = new Set<string>()
  for (const rule of rules) {
    const regex = new RegExp(rule.pattern.source, rule.pattern.flags.includes('g') ? rule.pattern.flags : rule.pattern.flags + 'g')
    let m: RegExpExecArray | null
    while ((m = regex.exec(value)) !== null) {
      if (rule.skipPlaceholders && isPlaceholder(m[1] ?? m[0])) continue
      if (!seen.has(m[0])) {
        seen.add(m[0])
        results.push({rule, match: m[0]})
      }
    }
  }
  return results
}

// ============================================================
// Verification
// ============================================================

type Verifier = (secret: string) => Promise<{status: VerificationStatus; details?: string}>

const verifiers = new Map<string, Verifier>()

// A provider that never answers would otherwise stall the whole scan.
const VERIFY_TIMEOUT_MS = 10_000

const sanityVerify: Verifier = async (s) => {
  try { const r = await fetch('https://api.sanity.io/v2021-06-07/users/me', {signal: AbortSignal.timeout(VERIFY_TIMEOUT_MS), headers: {Authorization: `Bearer ${s}`}}); if (r.status === 200) { const d = await r.json() as any; return {status: 'verified', details: `Active (${d.name || d.email || 'unknown user'})`} } return r.status === 401 ? {status: 'invalid'} : {status: 'error'} } catch { return {status: 'error'} }
}
verifiers.set('sanity-robot-token', sanityVerify)
verifiers.set('sanity-user-token', sanityVerify)
verifiers.set('sanity-3p-token', sanityVerify)

verifiers.set('stripe-live-secret', async (s) => {
  try { const r = await fetch('https://api.stripe.com/v1/charges?limit=1', {signal: AbortSignal.timeout(VERIFY_TIMEOUT_MS), headers: {Authorization: `Bearer ${s}`}}); return (r.status === 200 || r.status === 403) ? {status: 'verified', details: 'Active Stripe key'} : r.status === 401 ? {status: 'invalid', details: 'Revoked'} : {status: 'error', details: `${r.status}`} } catch { return {status: 'error'} }
})
verifiers.set('stripe-live-restricted', verifiers.get('stripe-live-secret')!)

const ghVerify: Verifier = async (s) => {
  try { const r = await fetch('https://api.github.com/user', {signal: AbortSignal.timeout(VERIFY_TIMEOUT_MS), headers: {Authorization: `Bearer ${s}`, 'User-Agent': 'sanity-scanner'}}); if (r.status === 200) { const d = await r.json() as any; return {status: 'verified', details: `Active (${d.login})`} } return r.status === 401 ? {status: 'invalid'} : {status: 'error'} } catch { return {status: 'error'} }
}
verifiers.set('github-pat', ghVerify)
verifiers.set('github-oauth', ghVerify)
verifiers.set('github-app-token', ghVerify)
verifiers.set('github-fine-grained-pat', ghVerify)

verifiers.set('slack-token', async (s) => {
  try { const r = await fetch('https://slack.com/api/auth.test', {signal: AbortSignal.timeout(VERIFY_TIMEOUT_MS), headers: {Authorization: `Bearer ${s}`}}); if (r.status === 200) { const d = await r.json() as any; return d.ok ? {status: 'verified', details: `Active (${d.team})`} : {status: 'invalid', details: d.error} } return {status: 'error'} } catch { return {status: 'error'} }
})

verifiers.set('openai-key', async (s) => {
  try { const r = await fetch('https://api.openai.com/v1/models', {signal: AbortSignal.timeout(VERIFY_TIMEOUT_MS), headers: {Authorization: `Bearer ${s}`}}); return (r.status === 200 || r.status === 429) ? {status: 'verified', details: 'Active OpenAI key'} : r.status === 401 ? {status: 'invalid'} : {status: 'error'} } catch { return {status: 'error'} }
})

verifiers.set('anthropic-key', async (s) => {
  try { const r = await fetch('https://api.anthropic.com/v1/models', {signal: AbortSignal.timeout(VERIFY_TIMEOUT_MS), headers: {'x-api-key': s, 'anthropic-version': '2023-06-01'}}); return (r.status === 200 || r.status === 429) ? {status: 'verified', details: 'Active Anthropic key'} : r.status === 401 ? {status: 'invalid'} : {status: 'error'} } catch { return {status: 'error'} }
})

verifiers.set('sendgrid-key', async (s) => {
  try { const r = await fetch('https://api.sendgrid.com/v3/scopes', {signal: AbortSignal.timeout(VERIFY_TIMEOUT_MS), headers: {Authorization: `Bearer ${s}`}}); return r.status === 200 ? {status: 'verified', details: 'Active SendGrid key'} : (r.status === 401 || r.status === 403) ? {status: 'invalid'} : {status: 'error'} } catch { return {status: 'error'} }
})

function hmacSha256(key: Buffer | string, data: string): Buffer { return createHmac('sha256', key).update(data).digest() }
function sha256(data: string): string { return createHash('sha256').update(data).digest('hex') }

export async function verifyAws(accessKeyId: string, secretAccessKey: string, sessionToken?: string): Promise<{status: VerificationStatus; details?: string}> {
  try {
    const host = 'sts.amazonaws.com', body = 'Action=GetCallerIdentity&Version=2011-06-15'
    const now = new Date(), amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, ''), dateStamp = amzDate.slice(0, 8)
    const canonicalHeaders = `content-type:application/x-www-form-urlencoded\nhost:${host}\nx-amz-date:${amzDate}\n` +
      (sessionToken ? `x-amz-security-token:${sessionToken}\n` : '')
    const signedHeaders = 'content-type;host;x-amz-date' + (sessionToken ? ';x-amz-security-token' : ''), payloadHash = sha256(body)
    const canonicalRequest = ['POST', '/', '', canonicalHeaders, signedHeaders, payloadHash].join('\n')
    const credentialScope = `${dateStamp}/us-east-1/sts/aws4_request`
    const stringToSign = ['AWS4-HMAC-SHA256', amzDate, credentialScope, sha256(canonicalRequest)].join('\n')
    const kSigning = hmacSha256(hmacSha256(hmacSha256(hmacSha256(`AWS4${secretAccessKey}`, dateStamp), 'us-east-1'), 'sts'), 'aws4_request')
    const signature = createHmac('sha256', kSigning).update(stringToSign).digest('hex')
    const res = await fetch(`https://${host}`, {method: 'POST', signal: AbortSignal.timeout(VERIFY_TIMEOUT_MS), headers: {'Content-Type': 'application/x-www-form-urlencoded', Host: host, 'X-Amz-Date': amzDate, ...(sessionToken ? {'X-Amz-Security-Token': sessionToken} : {}), Authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`}, body})
    const text = await res.text()
    if (res.status === 200) { const arn = text.match(/<Arn>([^<]+)<\/Arn>/)?.[1] ?? 'unknown'; const acct = text.match(/<Account>([^<]+)<\/Account>/)?.[1] ?? 'unknown'; return {status: 'verified', details: `Active (account: ${acct}, arn: ${arn})`} }
    if (res.status === 403 && (text.includes('InvalidClientTokenId') || text.includes('SignatureDoesNotMatch'))) return {status: 'invalid', details: 'Invalid AWS credentials'}
    return {status: 'error', details: `Status ${res.status}`}
  } catch { return {status: 'error', details: 'Verification failed'} }
}

export function getVerifier(ruleId: string): Verifier | undefined {
  return verifiers.get(ruleId)
}

// ============================================================
// Document scanning
// ============================================================

export interface ScanOptions {
  /** Also flag high-entropy values in fields whose names suggest a secret. */
  entropy?: boolean
}

export function scanDocument(doc: Record<string, unknown>, options: ScanOptions = {}): Finding[] {
  const documentId = typeof doc._id === 'string' ? doc._id : 'unknown'
  const documentType = typeof doc._type === 'string' ? doc._type : 'unknown'
  const findings: Finding[] = []
  const add = (rule: Pick<DetectionRule, 'id' | 'name' | 'severity'>, path: string, match: string) =>
    findings.push({
      ruleId: rule.id, ruleName: rule.name, severity: rule.severity,
      documentId, documentType, fieldPath: path,
      matchedValue: match, maskedValue: maskSecret(match), verified: 'skipped',
    })
  for (const {value, path} of extractStrings(doc)) {
    const matches = runRules(value)
    for (const {rule, match} of matches) add(rule, path, match)
    if (options.entropy && !matches.length) {
      const candidate = highEntropyCandidate(value, path)
      if (candidate) add(ENTROPY_RULE, path, candidate)
    }
  }
  // A temporary key next to its session token may still be usable.
  if (findings.some((f) => f.ruleId === 'aws-session-token')) {
    for (const f of findings) if (f.ruleId === 'aws-temporary-access-key') f.severity = 'critical'
  }
  return findings
}

// ============================================================
// Entropy detection
// ============================================================

const ENTROPY_RULE = {id: 'high-entropy', name: 'Possible secret (high entropy)', severity: 'medium'} as const

// Matched against the last key in the field path, e.g. `stripeSecret` or `api_key`.
const SECRET_FIELD = /secret|token|api[_-]?key|passw(?:or)?d|bearer|credential|private[_-]?key|access[_-]?key|signing[_-]?key/i
// A placeholder must be the whole value: `Yours2024!xK` or `insertCoin9x8y7z` are real passwords.
const PLACEHOLDER = new RegExp([
  /^<[^>]*>$/, /^\$\{[^}]*\}$/, /^\{\{.*\}\}$/, /^%[^%]*%$/,
  /^(?:process\.env|import\.meta\.env)\.\w+$/,
  // Words joined by separators: `your-api-key-here`, `YOUR_API_KEY`, `replace_me`.
  /^(?:your|my|example|sample|insert|replace|enter|dummy|fake)(?:[-_.][a-z0-9]+)*$/,
  /^change[-_]?me\d*$/, /^\[?(?:redacted|placeholder|hidden|removed)\]?$/,
  /^[x*•.\-_]+$/, /^(.)\1+$/,
  /^(?:password\d*|passw0rd|secret|mysecret|supersecret|admin\d*|test\d*|token|apikey|api_key|12345678\d*|qwerty\d*|letmein)$/,
].map((r) => r.source).join('|'), 'i')

// Looser check for entropy findings, which have no format to go on: any placeholder word counts.
const PLACEHOLDER_WORDS = /your[_-]?|example|placeholder|changeme|dummy|redacted|insert|replace|(.)\1{5,}/i

export function isPlaceholder(value: string): boolean {
  return PLACEHOLDER.test(value)
}

/** Bits per character, from character frequencies. */
export function shannonEntropy(value: string): number {
  const counts = new Map<string, number>()
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  let bits = 0
  for (const n of counts.values()) bits -= (n / value.length) * Math.log2(n / value.length)
  return bits
}

/**
 * Returns the part of a value that looks machine-generated, when the field name suggests a
 * secret. Entropy is scored against the most a string of that length and alphabet can reach,
 * since short strings and hex can never score as high as long base64.
 */
export function highEntropyCandidate(value: string, path: string): string | undefined {
  const field = path.split('.').pop()?.replace(/\[\d+\]$/, '') ?? ''
  if (!SECRET_FIELD.test(field)) return undefined
  for (const word of value.split(/[\s"'`,;]+/)) {
    const candidate = word.replace(/^(?:bearer|basic|token)[:=]?/i, '')
    if (candidate.length < 20 || candidate.length > 512) continue
    if (!/^[A-Za-z0-9+/=_.~-]+$/.test(candidate) || !/[A-Za-z]/.test(candidate) || !/\d/.test(candidate)) continue
    if (isPlaceholder(candidate) || PLACEHOLDER_WORDS.test(candidate)) continue
    const alphabet = /^[0-9a-f]+$/i.test(candidate) ? 16 : 64
    const max = Math.log2(Math.min(candidate.length, alphabet))
    if (shannonEntropy(candidate) >= 0.8 * max) return candidate
  }
  return undefined
}

/** `sanity` checks only Sanity tokens, which go back to Sanity; `all` also calls third-party providers. */
export type VerifyScope = 'sanity' | 'all'

export function isSanityRule(ruleId: string): boolean {
  return ruleId.startsWith('sanity-')
}

export function hasLiveCheck(ruleId: string): boolean {
  return verifiers.has(ruleId) || ruleId.startsWith('aws-')
}

/**
 * Verify findings, including AWS key pair correlation.
 * Mutates findings in place.
 */
export async function verifyFindings(findings: Finding[], scope: VerifyScope = 'all'): Promise<void> {
  for (const f of findings) {
    if (scope === 'sanity' && !isSanityRule(f.ruleId)) continue
    if (f.ruleId === 'aws-access-key' || f.ruleId === 'aws-temporary-access-key') {
      const secretKeyFinding = findings.find((sf) => sf.ruleId === 'aws-secret-key')
      const sessionToken = findings.find((sf) => sf.ruleId === 'aws-session-token')?.matchedValue.match(/[A-Za-z0-9/+=]{100,}/)?.[0]
      // Without its session token a temporary key always fails, which says nothing about whether it is live.
      if (secretKeyFinding && (f.ruleId === 'aws-access-key' || sessionToken)) {
        const skMatch = secretKeyFinding.matchedValue.match(/[A-Za-z0-9/+=]{40}/)
        if (skMatch) {
          const result = await verifyAws(f.matchedValue, skMatch[0], f.ruleId === 'aws-temporary-access-key' ? sessionToken : undefined)
          f.verified = result.status; f.verificationDetails = result.details
          if (result.status === 'verified') { secretKeyFinding.verified = 'verified'; secretKeyFinding.verificationDetails = result.details }
        }
      }
      continue
    }
    const verifier = verifiers.get(f.ruleId)
    if (verifier) {
      const key = `${f.ruleId}:${f.matchedValue}`
      if (!verifyCache.has(key)) verifyCache.set(key, verifier(f.matchedValue))
      const result = await verifyCache.get(key)!
      f.verified = result.status; f.verificationDetails = result.details
    }
  }
}

// One check per distinct secret, however many documents repeat it.
const verifyCache = new Map<string, ReturnType<Verifier>>()
