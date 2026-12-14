// Preloaded with --import: serves MOCK_DOCS for every dataset in MOCK_DATASETS (default `production`)
// and records every request in MOCK_LOG.
import {appendFileSync} from 'node:fs'

const docs = JSON.parse(process.env.MOCK_DOCS)
globalThis.fetch = async (url, init = {}) => {
  url = String(url)
  appendFileSync(process.env.MOCK_LOG, url + '\n')
  if (url.endsWith('/datasets')) return Response.json((process.env.MOCK_DATASETS ?? 'production').split(',').map((name) => ({name})))
  if (url.includes('/data/export/')) return new Response(docs.map((d) => JSON.stringify(d)).join('\n'))
  if (url === 'https://api.sanity.io/v2021-06-07/users/me') {
    const live = init.headers?.Authorization?.endsWith(process.env.MOCK_LIVE_TOKEN)
    return live ? Response.json({name: 'Robot'}) : new Response('{}', {status: 401})
  }
  return new Response('{}', {status: 401})
}
