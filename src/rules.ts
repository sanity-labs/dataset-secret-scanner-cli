import type {DetectionRule} from './types.js'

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

// Compiled once with the global flag so each rule can report every match in a string.
const compiled = rules.map((rule) => ({rule, regex: new RegExp(rule.pattern.source, rule.pattern.flags.replace('g', '') + 'g')}))

export function runRules(value: string): Array<{rule: DetectionRule; match: string}> {
  const results: Array<{rule: DetectionRule; match: string}> = []
  const seen = new Set<string>()
  for (const {rule, regex} of compiled) {
    regex.lastIndex = 0
    let m: RegExpExecArray | null
    while ((m = regex.exec(value)) !== null) {
      if (rule.skipPlaceholders && isPlaceholder(m[1] ?? m[0])) continue
      if (seen.has(m[0])) continue
      seen.add(m[0])
      results.push({rule, match: m[0]})
    }
  }
  return results
}

export function maskSecret(value: string): string {
  if (value.length < 8) return '*'.repeat(value.length)
  if (value.length < 12) return value.slice(0, 2) + '****' + value.slice(-2)
  return value.slice(0, 4) + '****' + value.slice(-4)
}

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

export function isPlaceholder(value: string): boolean {
  return PLACEHOLDER.test(value)
}

/** Looser check for values with no known format to go on: any placeholder word counts. */
export const PLACEHOLDER_WORDS = /your[_-]?|example|placeholder|changeme|dummy|redacted|insert|replace|(.)\1{5,}/i
