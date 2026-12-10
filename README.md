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

# Find secrets without checking whether they are live (see "What leaves your machine")
npx @sanity-labs/dataset-secret-scanner-cli --project <projectId> --no-verify

# A local export, with no network access at all
npx sanity dataset export production production.tar.gz
npx @sanity-labs/dataset-secret-scanner-cli --file production.tar.gz
```

Each finding shows whether the secret is still live, with live ones first. Sanity tokens are checked against `GET /users/me`.

`LIVE?` shows `YES` when the provider accepts the secret, `no (revoked or invalid)` only when the provider explicitly rejects it, `unknown (check failed)` when the check gets no clear answer, and `not checked` when it cannot run.

Live checks exist for Sanity tokens, Stripe, GitHub, Slack tokens, OpenAI, Anthropic, SendGrid, and AWS key pairs (both keys in the same document). Everything else is reported as `not checked`: database URLs, private keys, GCP keys, Slack webhooks, Mailgun, Twilio, JWTs and generic `password = "..."` matches.

Options: `--json` for machine-readable output, `--no-verify` to skip the live check.

Exit codes: `0` no findings, `1` findings, `2` error.

## What leaves your machine

- **Project mode** downloads the dataset from the Sanity export API with your token.
- **`--anonymous`** downloads the dataset from the Sanity export API without a token.
- **File mode** makes no network requests.
- **Live checks** (on by default, `--no-verify` turns them off) send each found secret to its provider's API (Sanity, GitHub, Stripe, AWS and others), once per distinct secret. Sanity token checks appear in your project's request logs.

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
