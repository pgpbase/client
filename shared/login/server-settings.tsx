import * as React from 'react'
import * as Kb from '@/common-adapters'
import logger from '@/logger'
import {File, Paths} from 'expo-file-system'
import {restartApp} from 'react-native-kb'

// Read by go/bind/custom_instance.go when the Go service starts. Paths.document
// is the app's files dir, the home dir Android passes to Go.
const configFile = () => new File(Paths.document, 'custom_server.json')

type Instance = {
  name: string
  api: string
  push: string
  bserver: string
  mdserver: string
  merkle_kids: Array<string>
  ca_pem: string
}

export const readCustomInstance = (): Instance | undefined => {
  try {
    const f = configFile()
    return f.exists ? (JSON.parse(f.textSync()) as Instance) : undefined
  } catch (e) {
    logger.warn('custom server config unreadable', e)
    return undefined
  }
}

const hostOf = (url: string) => url.replace(/^[a-z+]+:\/\//i, '').replace(/\/.*$/, '')

// The host is always shown: a server picks its own name and could call
// itself keybase.io.
export const instanceLabel = (i?: Instance) => {
  if (!i) return 'keybase.io'
  const host = hostOf(i.api)
  return i.name ? `${i.name} (${host})` : host
}

// A bare address means https; plain http only when typed out. The
// well-known path is added unless the URL already names a .json file.
const descriptorURL = (input: string) => {
  const s = input.trim().replace(/\/+$/, '')
  const u = /^https?:\/\//i.test(s) ? s : `https://${s}`
  return /\.json$/i.test(u) ? u : `${u}/.well-known/keybase-instance.json`
}

const isInstance = (x: unknown): x is Instance => {
  const i = x as Partial<Instance> | undefined
  return (
    !!i &&
    typeof i.api === 'string' &&
    typeof i.push === 'string' &&
    typeof i.bserver === 'string' &&
    typeof i.mdserver === 'string' &&
    Array.isArray(i.merkle_kids) &&
    i.merkle_kids.length > 0 &&
    typeof i.ca_pem === 'string' &&
    i.ca_pem.includes('BEGIN CERTIFICATE')
  )
}

const fetchInstance = async (input: string): Promise<{instance: Instance; url: string}> => {
  const url = descriptorURL(input)
  let timer: ReturnType<typeof setTimeout> | undefined
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error('timed out')), 10000)
  })
  const load = async () => {
    const res = await fetch(url)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const body: unknown = await res.json()
    if (!isInstance(body)) throw new Error('not a Keybase server description')
    return {instance: body, url}
  }
  try {
    return await Promise.race([load(), timeout])
  } catch (e) {
    const why = e instanceof Error ? e.message : String(e)
    const hint = url.startsWith('https://') && !/^https:/i.test(input.trim()) ? ' (for plain http, enter http://…)' : ''
    throw new Error(`${url}: ${why}${hint}`, {cause: e})
  } finally {
    clearTimeout(timer)
  }
}

// Anything here in plain text can be read or replaced on the network path.
const plaintextParts = (f: {instance: Instance; url: string}) =>
  [
    f.url.startsWith('http://') && 'this description (and with it the certificate the app will trust)',
    f.instance.api.startsWith('http://') && 'the API, including your session',
    !f.instance.push.startsWith('fmprpc+tls://') && 'chat and notifications',
  ].filter((p): p is string => !!p)

const Row = ({label, value}: {label: string; value: string}) => (
  <Kb.Box2 direction="vertical" fullWidth={true}>
    <Kb.Text type="BodySmall">{label}</Kb.Text>
    <Kb.Text type="BodySemibold" selectable={true}>
      {value}
    </Kb.Text>
  </Kb.Box2>
)

const ServerSettings = () => {
  const [current] = React.useState(readCustomInstance)
  const [address, setAddress] = React.useState('')
  const [busy, setBusy] = React.useState(false)
  const [error, setError] = React.useState('')
  const [found, setFound] = React.useState<{instance: Instance; url: string} | undefined>(undefined)

  const onChangeAddress = (a: string) => {
    setAddress(a)
    setFound(undefined)
  }

  const onLookup = () => {
    if (busy || !address.trim()) return
    setBusy(true)
    setError('')
    setFound(undefined)
    fetchInstance(address)
      .then(f => {
        setFound(f)
        setBusy(false)
      })
      .catch((e: unknown) => {
        setError(e instanceof Error ? e.message : String(e))
        setBusy(false)
      })
  }

  const onUse = () => {
    if (!found) return
    try {
      configFile().writeSync(JSON.stringify(found.instance))
      restartApp()
    } catch (e) {
      setError(`could not save: ${e instanceof Error ? e.message : String(e)}`)
    }
  }

  const onUseKeybase = () => {
    try {
      const f = configFile()
      if (f.exists) f.delete()
      restartApp()
    } catch (e) {
      setError(`could not reset: ${e instanceof Error ? e.message : String(e)}`)
    }
  }

  return (
    <Kb.ScrollView>
      <Kb.Box2 direction="vertical" fullWidth={true} gap="small" padding="medium">
        <Kb.Text type="Body">
          Using <Kb.Text type="BodySemibold">{instanceLabel(current)}</Kb.Text>. Each server keeps its own
          accounts and data on this device. Switching restarts the app.
        </Kb.Text>
        {current ? <Kb.Button label="Switch back to keybase.io" mode="Secondary" onClick={onUseKeybase} /> : null}
        <Kb.Text type="BodySmall">Self-hosted server address</Kb.Text>
        <Kb.Input3
          textType="BodySemibold"
          placeholder="kb.example.com or http://192.168.1.5:3000"
          autoCapitalize="none"
          autoCorrect={false}
          onChangeText={onChangeAddress}
          onEnterKeyDown={onLookup}
          value={address}
        />
        <Kb.Button label="Look up" onClick={onLookup} waiting={busy} disabled={!address.trim()} />
        {error ? <Kb.Text type="BodySmallError">{error}</Kb.Text> : null}
        {found ? (
          <Kb.Box2 direction="vertical" fullWidth={true} gap="tiny">
            {plaintextParts(found).length ? (
              <Kb.Banner color="yellow">
                {`Not encrypted: ${plaintextParts(found).join('; ')}. Anyone on the network path can read or replace it. Only continue on a network you trust.`}
              </Kb.Banner>
            ) : null}
            <Row label="Name" value={found.instance.name || hostOf(found.instance.api)} />
            <Row label="API" value={found.instance.api} />
            <Row label="Chat and notifications" value={found.instance.push} />
            <Row label="Files" value={`${found.instance.bserver}, ${found.instance.mdserver}`} />
            <Row label="Merkle signing key" value={found.instance.merkle_kids.join('\n')} />
            <Kb.Button label={`Use ${instanceLabel(found.instance)} and restart`} onClick={onUse} />
          </Kb.Box2>
        ) : null}
        <Kb.Text type="BodySmall">
          pgpbase is an independent app built from the open-source Keybase client. It is not affiliated
          with or endorsed by Keybase, Inc. or Zoom.
        </Kb.Text>
      </Kb.Box2>
    </Kb.ScrollView>
  )
}

export default ServerSettings
