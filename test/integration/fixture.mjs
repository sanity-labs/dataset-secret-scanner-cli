// Known documents for the integration project: fake secrets the scanner must find, and decoys it must not.
// Secrets are built at runtime from filler so no real-looking token is committed to the repo.

const filler = 'aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA'.repeat(10)
const fake = (prefix, length) => prefix + filler.slice(0, length - prefix.length)

export const PUBLIC_DATASET = 'scanner-public'
// Free projects allow two datasets, so the default `production` dataset is the private one.
export const PRIVATE_DATASET = 'production'

export const secrets = {
  robot: fake('sk', 180),
  github: fake('ghp_', 40),
  stripe: fake('sk_live_', 40),
  entropy: 'q7Ld9xKp2VmZ4tRb8NwY3cHf6JsG',
}

/** Documents per dataset, and the findings each document must produce as [ruleId, fieldPath]. */
export const datasets = {
  [PUBLIC_DATASET]: [
    {doc: {_id: 'published-robot', _type: 'siteSettings', env: `SANITY_API_TOKEN=${secrets.robot}`}, expect: [['sanity-robot-token', 'env']]},
    {doc: {_id: 'drafts.draft-github', _type: 'post', body: [{_type: 'block', _key: 'k1', children: [{_type: 'span', _key: 's1', text: `token ${secrets.github}`}]}]},
      expect: [['github-pat', 'body[0].children[0].text']], draft: true},
    {doc: {_id: 'secrets.integration', _type: 'pluginSecrets', secrets: {stripe: secrets.stripe}}, expect: [['stripe-live-secret', 'secrets.stripe']], dotted: true},
    {doc: {_id: 'entropy-only', _type: 'integration', apiKey: secrets.entropy}, expect: [], entropy: [['high-entropy', 'apiKey']]},
    // Decoys: each was a false positive in an earlier version.
    {doc: {_id: 'decoy-slug', _type: 'article', slug: {_type: 'slug', current: 'risk-management-for-small-business-owners'}}, expect: []},
    {doc: {_id: 'decoy-placeholders', _type: 'tutorial', code: 'api_key = "<YOUR_API_KEY>"\npassword: "password"\nsecret = "diet Dr.Pepper"'}, expect: []},
    {doc: {_id: 'decoy-presigned', _type: 'link', url: 'https://b.s3.amazonaws.com/a.pdf?X-Amz-Credential=ASIAQ7HQ2RX1KM3ZBAIZ%2F20231010%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Expires=300'}, expect: []},
  ],
  [PRIVATE_DATASET]: [
    {doc: {_id: 'private-robot', _type: 'siteSettings', token: secrets.robot}, expect: [['sanity-robot-token', 'token']]},
  ],
}
