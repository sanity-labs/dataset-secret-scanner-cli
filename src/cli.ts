#!/usr/bin/env node
import {readFileSync} from 'node:fs'
import {parseArgs} from 'node:util'
import {scanDocument, verifyFindings, type Finding} from './scanner.js'
import {exportLines, fileLines, listDatasets, resolveToken} from './sources.js'

const HELP = `Scan Sanity datasets for leaked secrets. Results stay on this machine.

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
      --verify           Check whether found secrets are live by calling each provider's API.
                         Off by default: it sends the secret to that provider, and Sanity
                         token checks appear in your project's request logs
      --json             Print findings as JSON
  -h, --help             Show this help

Auth (project mode): SANITY_AUTH_TOKEN, otherwise your \`sanity login\` session.
The token needs read access to the datasets, including drafts.

Exit codes: 0 no findings, 1 findings, 2 error.
`

interface Target {
  label: string
  anonymous?: boolean
  lines: () => AsyncGenerator<string>
}

interface Result {
  label: string
  documents: number
  findings: Finding[]
}

const SEVERITY_ORDER = {critical: 0, high: 1, medium: 2, low: 3}

async function main(): Promise<number> {
  const {values} = parseArgs({
    options: {
      project: {type: 'string', short: 'p'},
      dataset: {type: 'string', short: 'd', multiple: true},
      file: {type: 'string', short: 'f', multiple: true},
      verify: {type: 'boolean', default: false},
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

  const targets: Target[] = (values.file ?? []).map((path) => ({label: path, lines: () => fileLines(path)}))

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

  const results: Result[] = []
  for (const target of targets) {
    log(`Scanning ${target.label}...`)
    const result: Result = {label: target.label, documents: 0, findings: []}
    for await (const line of target.lines()) {
      let doc: Record<string, unknown>
      try {
        doc = JSON.parse(line)
      } catch {
        continue
      }
      result.documents++
      const findings = scanDocument(doc)
      if (findings.length && values.verify) await verifyFindings(findings)
      result.findings.push(...findings)
    }
    result.findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity])
    log(`  ${result.documents} documents, ${result.findings.length} findings`)
    if (target.anonymous && result.documents === 0) {
      log('  Nothing is readable without a token: the dataset is private or empty.')
    }
    results.push(result)
  }

  if (values.json) printJson(results)
  else printTable(results, values.verify)

  return results.some((r) => r.findings.length) ? 1 : 0
}

function log(message: string): void {
  process.stderr.write(`${message}\n`)
}

function printJson(results: Result[]): void {
  // Masked values only: the raw secret never leaves the scanner.
  const out = results.map(({label, documents, findings}) => ({
    source: label,
    documents,
    findings: findings.map(({matchedValue: _, ...f}) => f),
  }))
  console.log(JSON.stringify(out, null, 2))
}

function printTable(results: Result[], verified: boolean): void {
  const columns = ['SEVERITY', 'RULE', 'DOCUMENT', 'FIELD', 'VALUE', ...(verified ? ['STATUS'] : [])]
  let total = 0
  for (const {label, findings} of results) {
    if (!findings.length) continue
    total += findings.length
    const rows = findings.map((f) => [
      f.severity, f.ruleName, f.documentId, f.fieldPath, f.maskedValue,
      ...(verified ? [f.verificationDetails ? `${f.verified}: ${f.verificationDetails}` : f.verified] : []),
    ])
    const widths = columns.map((c, i) => Math.max(c.length, ...rows.map((r) => r[i].length)))
    const fmt = (row: string[]) => row.map((cell, i) => cell.padEnd(widths[i])).join('  ').trimEnd()
    console.log(`\n${label}\n${fmt(columns)}\n${rows.map(fmt).join('\n')}`)
  }

  console.log(`\n${total} finding(s) in ${results.length} source(s).`)
  if (results.some((r) => r.findings.some((f) => f.ruleId.startsWith('sanity-')))) {
    console.log(
      '\nSanity tokens found. Revoke them in Manage (API > Tokens) and create replacements.\n' +
        'Deleting a token from the document is not enough: earlier revisions stay in document history.',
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
