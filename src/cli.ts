#!/usr/bin/env node
import {readFileSync} from 'node:fs'
import {parseArgs} from 'node:util'
import {scanDocument} from './scanner.js'
import type {Finding} from './types.js'
import {hasLiveCheck, verifyFindings, type VerifyScope} from './verify.js'
import {exportLines, fileLines, listDatasets, resolveToken} from './sources.js'

const HELP = `Scan Sanity datasets for leaked secrets. Findings are printed here and never stored.

Usage:
  dataset-secret-scanner-cli --project <id> [--dataset <name>...]
  dataset-secret-scanner-cli --project <id> --dataset <name> --anonymous
  dataset-secret-scanner-cli --file <export.tar.gz|data.ndjson>...

Options:
  -p, --project <id>     Project to scan through the Sanity export API
  -d, --dataset <name>   Dataset to scan (repeatable). Default: every dataset in the project
      --anonymous        Scan without a token, seeing only what anyone on the internet can read
                         (published documents in public datasets). Requires --dataset
  -f, --file <path>      Scan a local \`sanity dataset export\` file instead (repeatable, no network)
      --verify           Check whether every found secret is live by sending it to its provider's
                         API (Sanity, GitHub, Stripe, AWS and others). Without it, project mode only
                         checks Sanity tokens (against Sanity), and --file and --anonymous check
                         nothing. Sanity token checks appear in the project's request logs
      --no-verify        Skip live checks, including Sanity tokens
      --entropy          Also flag random-looking values in fields named like secrets (token,
                         secret, apiKey, password...). Catches custom secrets the rules miss;
                         expect some false positives
      --json             Print findings as JSON
  -h, --help             Show this help

Auth (project mode): SANITY_AUTH_TOKEN, otherwise your \`sanity login\` session.
The token needs read access to the datasets, including drafts.

Exit codes: 0 no findings, 1 findings, 2 error or incomplete scan (records that could not be read).
`

interface Target {
  label: string
  anonymous?: boolean
  local?: boolean
  lines: () => AsyncGenerator<string>
}

interface Result {
  label: string
  documents: number
  /** Lines that were not valid JSON, so the scan did not cover them. */
  skipped: number
  findings: Finding[]
  scope: VerifyScope | 'none'
}

const SEVERITY_ORDER = {critical: 0, high: 1, medium: 2, low: 3}
// Live secrets first: they are the ones to act on now.
const STATUS_ORDER = {verified: 0, error: 1, skipped: 2, invalid: 3}

function statusLabel(f: Finding, scope: VerifyScope | 'none'): string {
  switch (f.verified) {
    case 'verified': return f.verificationDetails ? `YES: ${f.verificationDetails}` : 'YES'
    case 'invalid': return 'no (revoked or invalid)'
    case 'error': return 'unknown (check failed)'
    default:
      if (!hasLiveCheck(f.ruleId)) return 'not checked (no live check for this type)'
      if (scope !== 'all') return 'not checked (use --verify)'
      if (f.ruleId === 'aws-temporary-access-key') return 'not checked (temporary key, needs its secret key and session token)'
      return f.ruleId.startsWith('aws-') ? 'not checked (needs both AWS keys in one document)' : 'not checked'
  }
}

async function main(): Promise<number> {
  const {values} = parseArgs({
    options: {
      project: {type: 'string', short: 'p'},
      dataset: {type: 'string', short: 'd', multiple: true},
      file: {type: 'string', short: 'f', multiple: true},
      verify: {type: 'boolean'},
      'no-verify': {type: 'boolean'},
      entropy: {type: 'boolean', default: false},
      anonymous: {type: 'boolean', default: false},
      json: {type: 'boolean', default: false},
      help: {type: 'boolean', short: 'h'},
      version: {type: 'boolean'},
    },
  })

  if (values.version) {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf-8'))
    console.log(pkg.version)
    return 0
  }
  if (values.help || (!values.project && !values.file?.length)) {
    console.log(HELP)
    return values.help ? 0 : 2
  }
  if (values.verify && values['no-verify']) throw new Error('Use either --verify or --no-verify, not both.')

  const targets: Target[] = (values.file ?? []).map((path) => ({label: path, local: true, lines: () => fileLines(path)}))

  if (values.project) {
    const projectId = values.project
    if (values.anonymous) {
      // Listing datasets always needs a token.
      if (!values.dataset?.length) throw new Error('--anonymous needs --dataset: listing datasets requires a token.')
      for (const dataset of values.dataset) {
        targets.push({label: `${projectId}/${dataset} (anonymous)`, anonymous: true, lines: () => exportLines(projectId, dataset)})
      }
    } else {
      const token = resolveToken()
      if (!token) {
        throw new Error(
          'No token found. Set SANITY_AUTH_TOKEN or run `npx sanity login`, ' +
            'or use --anonymous --dataset <name> to scan what is publicly readable.',
        )
      }
      const datasets = values.dataset?.length ? values.dataset : await listDatasets(projectId, token)
      for (const dataset of datasets) {
        targets.push({label: `${projectId}/${dataset}`, lines: () => exportLines(projectId, dataset, token)})
      }
    }
  }

  // Local files promise no network, and anonymous scans can cover data you do not own, so both
  // check nothing unless asked. Project mode checks Sanity tokens, which only go back to Sanity.
  const scopeFor = (t: Target): VerifyScope | 'none' =>
    values['no-verify'] ? 'none' : values.verify ? 'all' : t.local || t.anonymous ? 'none' : 'sanity'
  const results: Result[] = []
  for (const target of targets) {
    log(`Scanning ${target.label}...`)
    const scope = scopeFor(target)
    const result: Result = {label: target.label, documents: 0, skipped: 0, findings: [], scope}
    for await (const line of target.lines()) {
      let doc: Record<string, unknown>
      try {
        doc = JSON.parse(line)
      } catch {
        result.skipped++
        continue
      }
      result.documents++
      const findings = scanDocument(doc, {entropy: values.entropy})
      if (findings.length && scope !== 'none') await verifyFindings(findings, scope)
      result.findings.push(...findings)
    }
    result.findings.sort(
      (a, b) => STATUS_ORDER[a.verified] - STATUS_ORDER[b.verified] || SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity],
    )
    log(`  ${result.documents} documents, ${result.findings.length} findings`)
    if (result.skipped) log(`  ${result.skipped} record(s) were not valid JSON and were not scanned.`)
    if (target.anonymous && result.documents === 0) {
      log('  Nothing is readable without a token: the dataset is private or empty.')
    }
    results.push(result)
  }

  if (values.json) printJson(results)
  else printTable(results)

  // Findings take priority; otherwise an incomplete scan must not look clean.
  if (results.some((r) => r.findings.length)) return 1
  return results.some((r) => r.skipped) ? 2 : 0
}

function log(message: string): void {
  process.stderr.write(`${message}\n`)
}

function printJson(results: Result[]): void {
  // Masked values only: the raw secret never leaves the scanner.
  const out = results.map(({label, documents, skipped, findings}) => ({
    source: label,
    documents,
    skipped,
    findings: findings.map(({matchedValue: _, ...f}) => f),
  }))
  console.log(JSON.stringify(out, null, 2))
}

function printTable(results: Result[]): void {
  let total = 0
  for (const {label, findings, scope} of results) {
    const verified = scope !== 'none'
    if (!findings.length) continue
    total += findings.length
    const columns = ['SEVERITY', 'LOOKS LIKE', 'DOCUMENT ID', 'FIELD', 'MASKED VALUE', ...(verified ? ['LIVE?'] : [])]
    const rows = findings.map((f) => [
      f.severity, f.ruleName, f.documentId, f.fieldPath, f.maskedValue,
      ...(verified ? [statusLabel(f, scope)] : []),
    ])
    const widths = columns.map((c, i) => Math.max(c.length, ...rows.map((r) => r[i].length)))
    const fmt = (row: string[]) => row.map((cell, i) => cell.padEnd(widths[i])).join('  ').trimEnd()
    console.log(`\n${label}\n${fmt(columns)}\n${rows.map(fmt).join('\n')}`)
  }

  const verified = results.some((r) => r.scope !== 'none' && r.findings.length)
  const all = results.flatMap((r) => r.findings)
  const live = all.filter((f) => f.verified === 'verified')
  console.log(`\n${total} finding(s) in ${results.length} source(s)${verified ? `, ${live.length} confirmed live` : ''}.`)
  const skipped = results.reduce((n, r) => n + r.skipped, 0)
  if (skipped) console.log(`\nIncomplete scan: ${skipped} record(s) could not be read and were not scanned.`)
  if (total) {
    console.log(
      '\nEach row is a value that looks like a secret, and the document and field it is in.\n' +
        (verified ? 'LIVE? shows whether the provider still accepts it. Live ones are listed first.\n' : '') +
        'Open the document to check the rest: pattern matches can be false positives.',
    )
  }
  const sanity = all.filter((f) => f.ruleId.startsWith('sanity-'))
  const liveSanity = sanity.filter((f) => f.verified === 'verified')
  if (liveSanity.length) {
    console.log(
      `\n${liveSanity.length} live Sanity token(s). Revoke them now in Manage (API > Tokens) and create replacements.\n` +
        'Deleting a token from the document is not enough: earlier revisions stay in document history.',
    )
  } else if (sanity.length) {
    console.log(
      '\nSanity tokens found' + (sanity.every((f) => f.verified !== 'skipped') ? ', none live.' : '.') +
        ' Make sure each one is revoked in Manage (API > Tokens), then remove it from the document.',
    )
  }
}

main().then(
  (code) => process.exit(code),
  (err) => {
    log(`Error: ${err instanceof Error ? err.message : err}`)
    process.exit(2)
  },
)
