# @sanity-labs/dataset-secret-scanner-cli

Scan Sanity datasets for leaked secrets: Sanity robot and user tokens, cloud keys, API tokens, private keys and database URLs. Results are printed locally and nothing is stored or sent anywhere else.

## Usage

Run it with `npx`. There is nothing to install or add to a project.

```bash
# Every dataset in a project, using your `sanity login` session or SANITY_AUTH_TOKEN
npx @sanity-labs/dataset-secret-scanner-cli --project <projectId>

# Specific datasets
npx @sanity-labs/dataset-secret-scanner-cli --project <projectId> --dataset production --dataset staging

# What anyone on the internet can read, with no token (public datasets only)
npx @sanity-labs/dataset-secret-scanner-cli --project <projectId> --dataset production --anonymous

# A local export, with no network access at all
npx sanity dataset export production production.tar.gz
npx @sanity-labs/dataset-secret-scanner-cli --file production.tar.gz
```

Options: `--json` for machine-readable output, `--verify` to check whether found secrets are still live.

Exit codes: `0` no findings, `1` findings, `2` error.

## What leaves your machine

- **Project mode** downloads the dataset from the Sanity export API with your token.
- **`--anonymous`** downloads the dataset from the Sanity export API without a token.
- **File mode** makes no network requests.
- **`--verify`** (off by default) sends each found secret to its provider's API (Sanity, GitHub, Stripe, AWS and others) to check whether it is live. Sanity token checks appear in your project's request logs.

Output shows masked values only (`skAb****xY12`), with the document ID and field path so you can find each one.

## Coverage

- Every document the export API returns for your token, including drafts and system documents. Use a token that can read all documents.
- With `--anonymous`, only published documents in public datasets: what an attacker without a token sees. A private dataset returns nothing, which the scanner reports rather than treating as clean.
- Sanity robot tokens: `sk` followed by 178 alphanumeric characters (180 total).
- The current version of each document only. Earlier revisions in document history are not scanned. If a secret was ever in a document, rotate it.
- Not covered: git history, built JS bundles, mobile apps. Use `gitleaks` or `trufflehog` for those.

## If you find a Sanity token

Revoke it in Manage (API > Tokens) and create a replacement. Removing it from the document is not enough.

## Development

```bash
npm install
npm test
node dist/cli.js --help
```
