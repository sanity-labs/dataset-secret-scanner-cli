import {isPlaceholder, PLACEHOLDER_WORDS} from './rules.js'

export const ENTROPY_RULE = {id: 'high-entropy', name: 'Possible secret (high entropy)', severity: 'medium'} as const

// Matched against the last key in the field path, e.g. `stripeSecret` or `api_key`.
const SECRET_FIELD = /secret|token|api[_-]?key|passw(?:or)?d|bearer|credential|private[_-]?key|access[_-]?key|signing[_-]?key/i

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
