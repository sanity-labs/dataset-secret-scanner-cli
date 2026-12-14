import {ENTROPY_RULE, highEntropyCandidate} from './entropy.js'
import {maskSecret, runRules} from './rules.js'
import type {DetectionRule, Finding} from './types.js'

export interface ScanOptions {
  /** Also flag high-entropy values in fields whose names suggest a secret. */
  entropy?: boolean
}

interface ExtractedString {
  value: string
  path: string
}

const SYSTEM_FIELDS = new Set([
  '_id', '_type', '_rev', '_createdAt', '_updatedAt',
  '_key', '_ref', '_dataset', '_projectId', '_strengthenOnPublish', '_weak',
])
const SKIP_FIELDS = new Set(['lqip', 'blurHash', 'sha1hash', 'assetId'])
const SKIP_PATH_PATTERNS = [/^metadata\.palette\b/, /^metadata\.dimensions\b/, /^metadata\.exif\b/]

/** Every string value of 8+ characters in a document, with its field path. */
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
    for (const [key, child] of Object.entries(value)) {
      if (SYSTEM_FIELDS.has(key) || SKIP_FIELDS.has(key)) continue
      const childPath = path ? `${path}.${key}` : key
      if (SKIP_PATH_PATTERNS.some((p) => p.test(childPath))) continue
      walk(child, childPath, results)
    }
  }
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
