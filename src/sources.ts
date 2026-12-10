/**
 * Document sources: the Sanity export API, or a local `sanity dataset export` file.
 * Every source yields NDJSON lines, one document per line.
 *
 * @module
 */

import {createReadStream, readFileSync} from 'node:fs'
import {homedir} from 'node:os'
import {join} from 'node:path'
import {Readable} from 'node:stream'
import {StringDecoder} from 'node:string_decoder'
import {createGunzip} from 'node:zlib'

const API_VERSION = 'v2021-06-07'

export function resolveToken(): string | undefined {
  if (process.env.SANITY_AUTH_TOKEN) return process.env.SANITY_AUTH_TOKEN
  try {
    const config = JSON.parse(readFileSync(join(homedir(), '.config', 'sanity', 'config.json'), 'utf-8'))
    return typeof config.authToken === 'string' ? config.authToken : undefined
  } catch {
    return undefined
  }
}

function apiBase(projectId: string): string {
  return `https://${projectId}.${process.env.SANITY_API_HOST || 'api.sanity.io'}/${API_VERSION}`
}

async function get(url: string, token?: string): Promise<Response> {
  const res = await fetch(url, token ? {headers: {Authorization: `Bearer ${token}`}} : {})
  if (res.ok) return res
  const body = (await res.text()).slice(0, 300)
  // A 401 means either a dead token ("Session not found") or a live one with no access to the project.
  if (res.status === 401 && body.includes('Session not found')) {
    throw new Error(
      'Sanity rejected the token: it is expired or invalid. ' +
        'Run `npx sanity login` again, or check SANITY_AUTH_TOKEN if you set it.',
    )
  }
  if (!token && res.status === 401) {
    throw new Error(`${url} needs a token (401). Run \`npx sanity login\` or set SANITY_AUTH_TOKEN.`)
  }
  if (res.status === 401 || res.status === 403) {
    throw new Error(`The token has no access to ${url} (${res.status}). Use a token with read access to the project.`)
  }
  throw new Error(`GET ${url} failed: ${res.status} ${body}`)
}

export async function listDatasets(projectId: string, token: string): Promise<string[]> {
  const res = await get(`${apiBase(projectId)}/datasets`, token)
  const datasets = (await res.json()) as Array<{name: string}>
  return datasets.map((d) => d.name)
}

/** Without a token, the export only contains what anyone can read: published documents in public datasets. */
export async function* exportLines(projectId: string, dataset: string, token?: string): AsyncGenerator<string> {
  const res = await get(`${apiBase(projectId)}/data/export/${encodeURIComponent(dataset)}`, token)
  if (!res.body) throw new Error(`Empty export response for ${dataset}`)
  yield* splitLines(Readable.fromWeb(res.body as import('node:stream/web').ReadableStream))
}

export async function* fileLines(path: string): AsyncGenerator<string> {
  if (/\.(tar\.gz|tgz)$/.test(path)) {
    yield* splitLines(tarEntry(createReadStream(path).pipe(createGunzip()), (name) => name.split('/').pop() === 'data.ndjson'))
  } else {
    yield* splitLines(createReadStream(path))
  }
}

async function* splitLines(chunks: AsyncIterable<Buffer | string>): AsyncGenerator<string> {
  const decoder = new StringDecoder('utf8')
  let carry = ''
  for await (const chunk of chunks) {
    const lines = (carry + (typeof chunk === 'string' ? chunk : decoder.write(chunk))).split('\n')
    carry = lines.pop() ?? ''
    for (const line of lines) if (line.trim()) yield line
  }
  carry += decoder.end()
  if (carry.trim()) yield carry
}

/**
 * Streams the body of the first tar entry whose name matches, skipping the rest
 * (export archives also hold every asset file). Handles ustar prefixes, PAX and
 * GNU long names.
 */
async function* tarEntry(tar: AsyncIterable<Buffer>, match: (name: string) => boolean): AsyncGenerator<Buffer> {
  let buf: Buffer = Buffer.alloc(0)
  let remaining = 0 // body bytes left in the current entry
  let padding = 0 // zero bytes after the body, up to the next 512-byte block
  let emitting = false
  let collecting: Buffer[] | null = null // body of a PAX or GNU long-name entry
  let longName: string | undefined

  for await (const chunk of tar) {
    buf = buf.length ? Buffer.concat([buf, chunk]) : chunk
    while (true) {
      if (remaining > 0) {
        if (buf.length === 0) break
        const part = buf.subarray(0, Math.min(remaining, buf.length))
        buf = buf.subarray(part.length)
        remaining -= part.length
        if (emitting) yield part
        else if (collecting) collecting.push(part)
        if (remaining > 0) break
        if (emitting) return
        if (collecting) {
          longName = parseLongName(Buffer.concat(collecting), longName)
          collecting = null
        }
        continue
      }
      if (padding > 0) {
        const skip = Math.min(padding, buf.length)
        buf = buf.subarray(skip)
        padding -= skip
        if (padding > 0) break
        continue
      }
      if (buf.length < 512) break
      const header = buf.subarray(0, 512)
      buf = buf.subarray(512)
      if (header.every((b) => b === 0)) continue

      const size = parseInt(cString(header.subarray(124, 136)).trim() || '0', 8)
      const type = String.fromCharCode(header[156])
      const prefix = cString(header.subarray(345, 500))
      const name = longName ?? (prefix ? `${prefix}/` : '') + cString(header.subarray(0, 100))
      remaining = size
      padding = (512 - (size % 512)) % 512

      if (type === 'x' || type === 'L') {
        collecting = []
        if (type === 'L') longName = undefined
      } else {
        longName = undefined
        emitting = (type === '0' || type === '\0') && match(name)
      }
      if (size === 0 && emitting) return
    }
  }
  if (!emitting) throw new Error('No data.ndjson found in export archive')
}

function cString(bytes: Buffer): string {
  const end = bytes.indexOf(0)
  return bytes.subarray(0, end === -1 ? bytes.length : end).toString('utf8')
}

/** GNU 'L' bodies are the name itself; PAX 'x' bodies are `<len> key=value\n` records. */
function parseLongName(body: Buffer, current: string | undefined): string | undefined {
  const text = cString(body)
  if (!/^\d+ /.test(text)) return text
  return text.match(/(?:^|\n)\d+ path=([^\n]*)/)?.[1] ?? current
}
