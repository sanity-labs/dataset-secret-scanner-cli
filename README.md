# @sanity-labs/dataset-secret-scanner-cli

Scan Sanity datasets for leaked secrets: Sanity robot and user tokens, cloud keys, API tokens, private keys and database URLs. Findings are printed locally and nothing is stored. See [What leaves your machine](#what-leaves-your-machine) for the network requests each mode makes.

## Usage

Run it with `npx`. There is nothing to install or add to a project.

```bash
# Every dataset in a project, using your `sanity login` session or SANITY_AUTH_TOKEN
npx @sanity-labs/dataset-secret-scanner-cli --project <projectId>

# Specific datasets
npx @sanity-labs/dataset-secret-scanner-cli --project <projectId> --dataset production --dataset staging

# What anyone on the internet can read, with no token (public datasets only)
npx @sanity-labs/dataset-secret-scanner-cli --project <projectId> --dataset production --anonymous

# Also flag random-looking values in fields named like secrets (token, apiKey, password...)
npx @sanity-labs/dataset-secret-scanner-cli --project <projectId> --entropy

# Check every finding with its provider, not just Sanity tokens (see "What leaves your machine")
npx @sanity-labs/dataset-secret-scanner-cli --project <projectId> --verify

# A local export, with no network access at all
npx sanity dataset export production production.tar.gz
npx @sanity-labs/dataset-secret-scanner-cli --file production.tar.gz
```

In project mode, Sanity tokens are checked against Sanity's `GET /users/me` to show whether they are still live, with live ones first. Other providers are only contacted with `--verify`.

`LIVE?` shows `YES` when the provider accepts the secret, `no (revoked or invalid)` only when the provider explicitly rejects it, `unknown (check failed)` when the check gets no clear answer, and `not checked` when it cannot run.

Live checks exist for Sanity tokens, Stripe, GitHub, Slack tokens, OpenAI, Anthropic, SendGrid, and AWS key pairs (both keys in the same document; temporary `ASIA` keys also need their session token). Without `--verify`, these show `not checked (use --verify)`, except Sanity tokens in project mode. Everything else is always `not checked`: database URLs, private keys, GCP keys, Slack webhooks, Mailgun, Twilio, JWTs and generic `password = "..."` matches.

Options: `--json` for machine-readable output, `--entropy` to flag random-looking values in secret-named fields, `--verify` to check every finding with its provider, `--no-verify` to skip live checks entirely.

Exit codes: `0` no findings, `1` findings, `2` error, or an incomplete scan with no findings (some records could not be read).

## What leaves your machine

- **Project mode** downloads the dataset from the Sanity export API with your token.
- **`--anonymous`** downloads the dataset from the Sanity export API without a token. No live checks unless you pass `--verify`.
- **File mode** makes no network requests unless you pass `--verify`.
- **Live checks** send each found secret to its provider's API, once per distinct secret. By default, project mode only checks Sanity tokens, against Sanity. `--verify` also checks third-party secrets with GitHub, Stripe, AWS and others, in any mode. `--no-verify` turns all checks off. Sanity token checks appear in your project's request logs.

Output shows masked values only (`skAb****xY12`), with the document ID and field path so you can find each one.

## Coverage

- Every document the export API returns for your token, including drafts and system documents. Use a token that can read all documents.
- With `--anonymous`, only published documents in public datasets: what an attacker without a token sees. A private dataset returns nothing, which the scanner reports rather than treating as clean.
- Sanity robot tokens: `sk` followed by 178 alphanumeric characters (180 total).
- Generic `password = "..."` style matches skip obvious placeholders (`<YOUR_API_KEY>`, `your-api-key`, `"password"`, `${API_KEY}`) and values containing spaces.
- AWS: long-term `AKIA` keys are critical. Temporary `ASIA` keys are medium unless their session token is in the same document, since they expire within hours. Key IDs inside presigned S3 URLs are not reported: those URLs never contain the secret key.
- With `--entropy`, values of 20+ characters that look machine-generated, in fields whose names suggest a secret (`token`, `secret`, `apiKey`, `password`, `bearer`, `credential` and similar). These are reported as `Possible secret (high entropy)` and never checked live. Obvious placeholders such as `<YOUR_API_KEY>` are skipped.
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
