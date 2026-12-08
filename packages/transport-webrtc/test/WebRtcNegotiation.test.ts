import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { WebRtcTransport } from '../src/WebRtcTransport.js'
import { identityFromSecretKey, toHex } from '@fips/core'
import type { WebRtcTransportConfig } from '../src/WebRtcTransportConfig.js'
import { validateWebRtcSignal, type WebRtcSignal } from '../src/WebRtcSignal.js'

function deferred<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>(done => { resolve = done })
  return { promise, resolve }
}

class FakeDataChannel extends EventTarget {
  readyState = 'connecting'
  binaryType = 'arraybuffer'
  deferCloseEvents = false
  sent: Uint8Array[] = []
  send(data: Uint8Array) { this.sent.push(new Uint8Array(data)) }
  close() {
    if (this.readyState === 'closed') return
    this.readyState = 'closed'
    const notify = () => this.dispatchEvent(new Event('close'))
    if (this.deferCloseEvents) setTimeout(notify, 1)
    else notify()
  }
}

class FakePeerConnection extends EventTarget {
  static instances: FakePeerConnection[] = []
  static offerGate: ReturnType<typeof deferred<RTCSessionDescriptionInit>> | undefined
  static localGate: ReturnType<typeof deferred<void>> | undefined
  static remoteGate: ReturnType<typeof deferred<void>> | undefined
  connectionState = 'new'
  iceConnectionState = 'new'
  iceGatheringState = 'gathering'
  signalingState = 'stable'
  deferCloseEvents = false
  localDescription: RTCSessionDescriptionInit | null = null
  remoteDescription: RTCSessionDescriptionInit | null = null
  ondatachannel?: (event: { channel: FakeDataChannel }) => void
  channel = new FakeDataChannel()
  setLocalCalls = 0
  private readonly initiator = FakePeerConnection.instances.length === 0

  constructor(readonly configuration?: RTCConfiguration) {
    super()
    FakePeerConnection.instances.push(this)
    if (!this.initiator) this.iceGatheringState = 'complete'
  }

  createDataChannel() { return this.channel }
  async createOffer() {
    return FakePeerConnection.offerGate?.promise ?? { type: 'offer', sdp: 'outgoing-sdp' }
  }
  async createAnswer() { return { type: 'answer', sdp: 'incoming-answer-sdp' } }
  async setLocalDescription(description: RTCSessionDescriptionInit) {
    this.setLocalCalls += 1
    if (this.initiator) await FakePeerConnection.localGate?.promise
    this.localDescription = description
  }
  async setRemoteDescription(description: RTCSessionDescriptionInit) {
    if (this.initiator) await FakePeerConnection.remoteGate?.promise
    this.remoteDescription = description
  }
  close() {
    if (this.connectionState === 'closed') return
    this.connectionState = 'closed'
    this.iceConnectionState = 'closed'
    this.channel.close()
    const notify = () => this.dispatchEvent(new Event('connectionstatechange'))
    if (this.deferCloseEvents) setTimeout(notify, 1)
    else notify()
  }
  finishGathering() {
    this.iceGatheringState = 'complete'
    this.dispatchEvent(new Event('icegatheringstatechange'))
  }
  connectChannel() {
    this.connectionState = 'connected'
    this.iceConnectionState = 'connected'
    this.channel.readyState = 'open'
    this.channel.dispatchEvent(new Event('open'))
    this.channel.dispatchEvent(new MessageEvent('message', {
      data: new Uint8Array([0xff, 0x46, 0x57, 0x52, 0x31]).buffer,
    }))
    this.dispatchEvent(new Event('connectionstatechange'))
  }
}

const remote = { transport: 'webrtc', addr: '' }
const transports: WebRtcTransport[] = []
const flush = () => vi.advanceTimersByTimeAsync(0)

async function fixture(
  sendGate?: ReturnType<typeof deferred<void>>,
  localScalar = 2,
  remoteScalar = 1,
  config: Partial<WebRtcTransportConfig> = {},
  send?: (signal: WebRtcSignal) => Promise<void>,
) {
  const secret = (scalar: number) => {
    const bytes = new Uint8Array(32)
    bytes[31] = scalar
    return bytes
  }
  const identities = await Promise.all([remoteScalar, localScalar].map(value => identityFromSecretKey(secret(value))))
  remote.addr = `02${toHex(identities[0]!.xOnlyPubkey)}`
  const sent: WebRtcSignal[] = []
  const states: string[] = []
  const transport = new WebRtcTransport({
    rtcPeerConnection: FakePeerConnection as unknown as typeof RTCPeerConnection,
    acceptConnections: true,
    ...config,
  })
  transports.push(transport)
  await transport.start({
    localIdentity: identities[1]!,
    onPacket: vi.fn(),
    onConnectionState: event => states.push(event.state),
    sendLinkNegotiation: async (_peer, signal) => {
      sent.push(signal as WebRtcSignal)
      await send?.(signal as WebRtcSignal)
      if (signal.kind === 'offer') await sendGate?.promise
    },
  })
  const result = transport.connect(remote).then(() => 'connected', error => error.message as string)
  await flush()
  return { transport, sent, states, result, authenticatedRemote: toHex(identities[0]!.publicKey) }
}

function incomingOffer(negotiationId: string): WebRtcSignal {
  return {
    version: 1,
    negotiationId,
    linkType: 'webrtc',
    kind: 'offer',
    createdAtMs: Date.now(),
    expiresAtMs: Date.now() + 60_000,
    payload: { sdp: 'incoming-sdp' },
  }
}

async function incomingWins(
  transport: WebRtcTransport,
  negotiationId = 'winning-incoming-offer',
  signalingPeer = remote.addr,
) {
  await transport.handleLinkNegotiation(signalingPeer, incomingOffer(negotiationId))
  const replacement = FakePeerConnection.instances.at(-1)!
  replacement.ondatachannel?.({ channel: replacement.channel })
  await flush()
  replacement.connectChannel()
  await flush()
  return replacement
}

beforeEach(() => {
  vi.useFakeTimers()
  FakePeerConnection.instances = []
  FakePeerConnection.offerGate = undefined
  FakePeerConnection.localGate = undefined
  FakePeerConnection.remoteGate = undefined
})

describe('WebRTC failed answer route recovery', () => {
  const noRoute = () => new Error('no route to 0123456789abcdef0123456789abcdef')

  it('recovers failed answer writes without replaying a successfully delivered signal', async () => {
    const delivered = new Set<string>()
    let attempts = 0
    const { transport, sent, states } = await fixture(undefined, 2, 1, {}, async signal => {
      if (++attempts <= 2) throw noRoute()
      // Existing peers reject repeated negotiation IDs: only the successful
      // write may reach this unchanged receiver-side replay check.
      validateWebRtcSignal(signal, {
        knownNegotiationIds: new Set(['winning-incoming-offer']),
        seenNegotiationIds: delivered,
        nowMs: Date.now(),
      })
      delivered.add(`${signal.negotiationId}:${signal.kind}`)
    })
    const result = incomingWins(transport).then(() => 'connected', error => error.message)
    await flush()
    const incoming = FakePeerConnection.instances.at(-1)!
    expect(incoming.connectionState).toBe('new')
    await vi.advanceTimersByTimeAsync(999)
    expect(sent).toHaveLength(1)
    await vi.advanceTimersByTimeAsync(2_001)
    expect(await result).toBe('connected')
    expect(states).toEqual(['connected'])
    expect(delivered.size).toBe(1)
    expect(sent).toHaveLength(3)
    expect(sent.every(signal => JSON.stringify(signal) === JSON.stringify(sent[0]))).toBe(true)
    await vi.advanceTimersByTimeAsync(60_000)
    expect(sent).toHaveLength(3)
    expect(states).toEqual(['connected'])
  })

  it('bounds unreachable answer retries and keeps the original failure', async () => {
    const { transport, sent } = await fixture(undefined, 2, 1, {}, async () => { throw noRoute() })
    const result = incomingWins(transport).then(() => 'connected', error => error.message)
    await vi.advanceTimersByTimeAsync(7_000)
    expect(await result).toBe(noRoute().message)
    expect(sent).toHaveLength(4)
    expect(FakePeerConnection.instances.at(-1)!.connectionState).toBe('closed')
    await vi.advanceTimersByTimeAsync(60_000)
    expect(sent).toHaveLength(4)
  })

  it.each(['deadline', 'stop'])('does not retry after the inbound negotiation loses ownership through %s', async reason => {
    const { transport, sent, states } = await fixture(undefined, 2, 1, { connectTimeoutMs: 500 }, async () => { throw noRoute() })
    const result = incomingWins(transport).then(() => 'settled', error => error.message)
    await flush()
    if (reason === 'stop') await transport.stop()
    await vi.advanceTimersByTimeAsync(1_000)
    await result
    expect(sent).toHaveLength(1)
    expect(states).not.toContain('connected')
  })

  it('does not retry unrelated answer errors', async () => {
    const { transport, sent } = await fixture(undefined, 2, 1, {}, async () => { throw new Error('invalid session') })
    const result = incomingWins(transport).then(() => 'connected', error => error.message)
    await flush()
    expect(await result).toBe('invalid session')
    await vi.advanceTimersByTimeAsync(60_000)
    expect(sent).toHaveLength(1)
  })

  it('does not resend a failed offer to older native admission code', async () => {
    const { sent, result } = await fixture(undefined, 2, 1, {}, async () => { throw noRoute() })
    FakePeerConnection.instances[0].finishGathering()
    await flush()
    expect(await result).toBe(noRoute().message)
    await vi.advanceTimersByTimeAsync(60_000)
    expect(sent.map(signal => signal.kind)).toEqual(['offer'])
  })
})

afterEach(async () => {
  for (const transport of transports.splice(0)) await transport.stop()
  vi.useRealTimers()
})

describe('WebRTC connection configuration', () => {
  const defaultServers = ['stun:stun.l.google.com:19302', 'stun:stun.cloudflare.com:3478']
  it.each([
    { name: 'omitted settings', config: {}, servers: defaultServers, timeout: 2_000 },
    {
      name: 'undefined settings',
      config: { stunServers: undefined, iceGatherTimeoutMs: undefined },
      servers: defaultServers,
      timeout: 2_000,
    },
    {
      name: 'explicit local-only settings',
      config: { stunServers: [], iceGatherTimeoutMs: 75 },
      servers: [],
      timeout: 75,
    },
    {
      name: 'custom servers and timeout',
      config: { stunServers: ['stun:custom.example:3478'], iceGatherTimeoutMs: 125 },
      servers: ['stun:custom.example:3478'],
      timeout: 125,
    },
  ])('uses $name for outgoing and incoming connections', async ({ config, servers, timeout }) => {
    const { transport, sent } = await fixture(undefined, 2, 1, config)
    const expected = { iceServers: servers.map(urls => ({ urls })) }
    expect(FakePeerConnection.instances[0].configuration).toEqual(expected)
    await vi.advanceTimersByTimeAsync(timeout - 1)
    expect(sent).toEqual([])
    await vi.advanceTimersByTimeAsync(1)
    expect(sent.map(signal => signal.kind)).toEqual(['offer'])
    const incoming = await incomingWins(transport)
    expect(incoming.configuration).toEqual(expected)
  })
})

describe('WebRTC simultaneous negotiation ownership', () => {
  it('hands an unanswered winning dial to a fresh peer retry without waiting for its deadline', async () => {
    const { transport, sent, states, result } = await fixture(undefined, 22, 1, { autoConnect: true })
    const outgoing = FakePeerConnection.instances[0]
    outgoing.deferCloseEvents = true
    outgoing.channel.deferCloseEvents = true
    outgoing.finishGathering()
    await flush()
    const oldOffer = sent[0]
    const first = incomingOffer('first-crossed-offer')
    await transport.handleLinkNegotiation(remote.addr, first)
    expect(sent.map(signal => signal.kind)).toEqual(['offer', 'reject'])
    await transport.handleLinkNegotiation(remote.addr, first)
    expect(sent.map(signal => signal.kind)).toEqual(['offer', 'reject'])
    expect(FakePeerConnection.instances).toHaveLength(1)

    const replacement = await incomingWins(transport, 'fresh-peer-retry')
    expect(await result).toBe('incoming WebRTC offer won simultaneous dial')
    expect(outgoing.connectionState).toBe('closed')
    expect(sent.map(signal => signal.kind)).toEqual(['offer', 'reject', 'answer'])
    expect(states).toEqual(['connected'])
    expect(Reflect.get(transport, 'autoConnectPolicy').cooldownUntil(remote.addr)).toBe(0)

    // Late replies and queued old-PC callbacks must not retire the new path.
    await transport.handleLinkNegotiation(remote.addr, { ...oldOffer, kind: 'answer', payload: { sdp: 'late' } })
    await transport.handleLinkNegotiation(remote.addr, { ...oldOffer, kind: 'reject', payload: {} })
    await vi.advanceTimersByTimeAsync(1)
    await transport.send(remote, new Uint8Array([51]))
    expect(replacement.channel.sent.at(-1)).toEqual(new Uint8Array([51]))
    expect(states).toEqual(['connected'])
  })

  it('retries a failed inbound handoff without imposing an outbound failure cooldown', async () => {
    const { transport, sent, result } = await fixture(undefined, 22, 1, { autoConnect: true, connectTimeoutMs: 1_000 })
    Reflect.get(transport, 'advertCache').store('known-peer', { remoteAddr: remote }, {
      created_at: Math.floor(Date.now() / 1_000), tags: [],
    })
    const retry = transport.discover()[Symbol.asyncIterator]().next().then(({ value }) => {
      void transport.connect(value.remoteAddr).catch(() => undefined)
    })
    FakePeerConnection.instances[0].finishGathering()
    await flush()
    await transport.handleLinkNegotiation(remote.addr, incomingOffer('first-crossed-offer'))
    await transport.handleLinkNegotiation(remote.addr, incomingOffer('fresh-peer-retry'))
    expect(await result).toBe('incoming WebRTC offer won simultaneous dial')
    expect(Reflect.get(transport, 'autoConnectPolicy').cooldownUntil(remote.addr)).toBe(0)
    await vi.advanceTimersByTimeAsync(1_000)
    expect(FakePeerConnection.instances[1].connectionState).toBe('closed')
    expect(Reflect.get(transport, 'autoReconnectTimers').has(remote.addr)).toBe(true)
    expect(Reflect.get(transport, 'autoConnectPolicy').cooldownUntil(remote.addr)).toBe(0)
    await vi.advanceTimersByTimeAsync(500)
    await retry
    expect(FakePeerConnection.instances).toHaveLength(3)
    expect(sent.map(signal => signal.kind)).toEqual(['offer', 'reject', 'answer', 'offer'])
  })

  it.each(['applying-answer', 'opening-data-channel'])('does not hand off a winning dial while %s', async phase => {
    const { transport, sent, result } = await fixture(undefined, 22, 1)
    const outgoing = FakePeerConnection.instances[0]
    outgoing.finishGathering()
    await flush()
    await transport.handleLinkNegotiation(remote.addr, incomingOffer('first-crossed-offer'))
    const gate = deferred<void>()
    if (phase === 'applying-answer') FakePeerConnection.remoteGate = gate
    const answer = transport.handleLinkNegotiation(remote.addr, {
      ...sent[0], kind: 'answer', payload: { sdp: 'valid-answer' },
    })
    await flush()
    await transport.handleLinkNegotiation(remote.addr, incomingOffer('fresh-peer-retry'))
    expect(FakePeerConnection.instances).toHaveLength(1)
    expect(sent.map(signal => signal.kind)).toEqual(['offer', 'reject', 'reject'])
    gate.resolve()
    await answer
    outgoing.connectChannel()
    await flush()
    expect(await result).toBe('connected')
  })

  it('keeps an early answer when the outgoing offer write resolves later', async () => {
    const sendGate = deferred<void>()
    const { transport, sent, result } = await fixture(sendGate, 22, 1)
    const outgoing = FakePeerConnection.instances[0]
    outgoing.finishGathering()
    await flush()
    await transport.handleLinkNegotiation(remote.addr, incomingOffer('first-crossed-offer'))
    await transport.handleLinkNegotiation(remote.addr, {
      ...sent[0], kind: 'answer', payload: { sdp: 'valid-answer' },
    })
    sendGate.resolve()
    await flush()
    await transport.handleLinkNegotiation(remote.addr, incomingOffer('fresh-peer-retry'))
    expect(FakePeerConnection.instances).toHaveLength(1)
    outgoing.connectChannel()
    await flush()
    expect(await result).toBe('connected')
  })

  it('reuses an incumbent for exact and opposite-parity connect requests', async () => {
    const { transport, states, result } = await fixture()
    const incumbent = FakePeerConnection.instances[0]
    incumbent.finishGathering()
    await flush()
    incumbent.connectChannel()
    await flush()
    expect(await result).toBe('connected')
    const opposite = { transport: 'webrtc', addr: `03${remote.addr.slice(2)}` }
    const connections = [...Reflect.get(transport, 'conns').values()]

    await transport.connect(remote)
    await transport.connect(opposite)
    expect(FakePeerConnection.instances).toEqual([incumbent])
    expect(Reflect.get(transport, 'pendingDials').size).toBe(0)
    expect(Reflect.get(transport, 'pendingConnects').size).toBe(0)
    expect(connections).toHaveLength(1)
    expect([...Reflect.get(transport, 'conns').values()]).toEqual(connections)
    expect(states).toEqual(['connected'])
    await transport.send(opposite, new Uint8Array([50]))
    expect(incumbent.channel.sent.at(-1)).toEqual(new Uint8Array([50]))
  })

  it('arbitrates an authenticated odd-key offer against the same even-key pending dial', async () => {
    const { transport, result, states, authenticatedRemote } = await fixture(undefined, 1, 22)
    expect(authenticatedRemote).toBe(`03${remote.addr.slice(2)}`)
    const outgoing = FakePeerConnection.instances[0]
    const replacement = await incomingWins(transport, 'odd-key-winning-offer', authenticatedRemote)
    expect(outgoing.connectionState).toBe('closed')
    expect(await result).toBe('incoming WebRTC offer won simultaneous dial')
    expect(states).toEqual(['connected'])
    await transport.send(remote, new Uint8Array([49]))
    expect(replacement.channel.sent.at(-1)).toEqual(new Uint8Array([49]))
  })

  it.each(['deadline', 'failed'])(
    'preserves the connected winner when a late crossed offer reaches %s',
    async reason => {
      const { transport, states, result } = await fixture(undefined, 2, 1, {
        maxConnections: 1,
        connectTimeoutMs: 500,
      })
      const lateOffer = incomingOffer('late-crossed-offer')
      const winner = FakePeerConnection.instances[0]
      winner.finishGathering()
      await flush()
      winner.connectChannel()
      await flush()
      expect(await result).toBe('connected')

      await transport.handleLinkNegotiation(remote.addr, lateOffer)
      const candidate = FakePeerConnection.instances.at(-1)!
      expect(candidate).not.toBe(winner)
      expect(winner.connectionState).toBe('connected')
      expect(states).toEqual(['connected'])
      await transport.send(remote, new Uint8Array([46]))
      expect(winner.channel.sent.at(-1)).toEqual(new Uint8Array([46]))

      candidate.ondatachannel?.({ channel: candidate.channel })
      await flush()
      if (reason === 'deadline') {
        await vi.advanceTimersByTimeAsync(500)
      } else {
        candidate.connectionState = 'failed'
        candidate.iceConnectionState = 'failed'
        candidate.dispatchEvent(new Event('connectionstatechange'))
        await flush()
      }
      expect(candidate.connectionState).toBe('closed')
      expect(winner.connectionState).toBe('connected')
      expect(states).toEqual(['connected'])
      await transport.send(remote, new Uint8Array([47]))
      expect(winner.channel.sent.at(-1)).toEqual(new Uint8Array([47]))
    },
  )

  it.each(['outgoing', 'incoming'])(
    'replaces an established %s path only after its candidate connects',
    async direction => {
      const { transport, sent, states, result } = await fixture(undefined, 2, 1, { maxConnections: 1 })
      let original = FakePeerConnection.instances[0]
      if (direction === 'outgoing') {
        original.finishGathering()
        await flush()
        original.connectChannel()
        await flush()
        expect(await result).toBe('connected')
      } else {
        original = await incomingWins(transport)
      }
      original.deferCloseEvents = true
      original.channel.deferCloseEvents = true

      await transport.handleLinkNegotiation(remote.addr, incomingOffer('valid-replacement'))
      const replacement = FakePeerConnection.instances.at(-1)!
      expect(replacement).not.toBe(original)
      expect(original.connectionState).toBe('connected')
      expect(states).toEqual(['connected'])
      const allocated = FakePeerConnection.instances.length
      await transport.handleLinkNegotiation(remote.addr, incomingOffer('extra-replacement'))
      expect(FakePeerConnection.instances).toHaveLength(allocated)
      expect(sent.at(-1)?.kind).toBe('reject')

      replacement.ondatachannel?.({ channel: replacement.channel })
      await flush()
      replacement.connectChannel()
      await flush()
      expect(original.connectionState).toBe('closed')
      expect(states).toEqual(['connected', 'connected'])
      await vi.advanceTimersByTimeAsync(1)
      expect(states).toEqual(['connected', 'connected'])
      await transport.send(remote, new Uint8Array([48]))
      expect(replacement.channel.sent.at(-1)).toEqual(new Uint8Array([48]))
    },
  )

  it.each(['outgoing', 'incoming'])(
    'reports an explicit %s close immediately and preserves its replacement after delayed close events',
    async direction => {
      const { transport, states, result } = await fixture()
      let current = FakePeerConnection.instances[0]
      if (direction === 'outgoing') {
        current.finishGathering()
        await flush()
        current.connectChannel()
        await flush()
        expect(await result).toBe('connected')
      } else {
        current = await incomingWins(transport)
      }
      expect(states).toEqual(['connected'])
      current.deferCloseEvents = true
      current.channel.deferCloseEvents = true

      await transport.close(remote)
      expect(states).toEqual(['connected', 'disconnected'])
      await transport.close(remote)
      expect(states).toEqual(['connected', 'disconnected'])

      const replacement = await incomingWins(transport, 'replacement-after-explicit-close')
      expect(states).toEqual(['connected', 'disconnected', 'connected'])
      await vi.advanceTimersByTimeAsync(1)
      expect(states).toEqual(['connected', 'disconnected', 'connected'])
      await transport.send(remote, new Uint8Array([45]))
      expect(replacement.channel.sent.at(-1)).toEqual(new Uint8Array([45]))
    },
  )

  it.each([[22, 1, false], [1, 22, true], [22, 22, false]] as const)(
    'uses full x-only ordering for local scalar%s versus remote scalar%s',
    async (localScalar: number, remoteScalar: number, accept: boolean) => {
      const { transport, sent } = await fixture(undefined, localScalar, remoteScalar)
      await transport.handleLinkNegotiation(remote.addr, {
        version: 1, negotiationId: 'parity-ordering-offer', linkType: 'webrtc', kind: 'offer',
        createdAtMs: Date.now(), expiresAtMs: Date.now() + 60_000,
        payload: { sdp: 'incoming-sdp' },
      })
      expect(sent.map(signal => signal.kind)).toEqual([accept ? 'answer' : 'reject'])
      expect(FakePeerConnection.instances).toHaveLength(accept ? 2 : 1)
    },
  )

  it('does not send a canceled offer or remove the winning connection after slow ICE gathering', async () => {
    const { transport, sent, states, result } = await fixture()
    const replacement = await incomingWins(transport)
    expect(await result).toBe('incoming WebRTC offer won simultaneous dial')
    expect(states).toContain('connected')

    await vi.advanceTimersByTimeAsync(2_000)

    expect(sent.map(signal => signal.kind)).toEqual(['answer'])
    expect(states).not.toContain('failed')
    expect(states).not.toContain('disconnected')
    await transport.send(remote, new Uint8Array([42]))
    expect(replacement.channel.sent.at(-1)).toEqual(new Uint8Array([42]))
  })

  it('stops a canceled createOffer continuation before setting its local description', async () => {
    const gate = deferred<RTCSessionDescriptionInit>()
    FakePeerConnection.offerGate = gate
    const { transport, sent } = await fixture()
    await incomingWins(transport)
    gate.resolve({ type: 'offer', sdp: 'canceled-sdp' })
    await vi.advanceTimersByTimeAsync(2_000)
    expect(FakePeerConnection.instances[0].setLocalCalls).toBe(0)
    expect(sent.map(signal => signal.kind)).toEqual(['answer'])
  })

  it('stops a canceled setLocalDescription continuation', async () => {
    const gate = deferred<void>()
    FakePeerConnection.localGate = gate
    const { transport, sent } = await fixture()
    await incomingWins(transport)
    gate.resolve()
    await vi.advanceTimersByTimeAsync(2_000)
    expect(sent.map(signal => signal.kind)).toEqual(['answer'])
  })

  it('does not install stale connection callbacks after a pending offer send resolves', async () => {
    const gate = deferred<void>()
    const { transport, sent, states } = await fixture(gate)
    FakePeerConnection.instances[0].finishGathering()
    await flush()
    expect(sent.map(signal => signal.kind)).toEqual(['offer'])
    const replacement = await incomingWins(transport)
    gate.resolve()
    await flush()
    expect(states).not.toContain('failed')
    await transport.send(remote, new Uint8Array([43]))
    expect(replacement.channel.sent.at(-1)).toEqual(new Uint8Array([43]))
  })

  it('ignores close callbacks from an already wired dial when an incoming offer wins', async () => {
    const { transport, states } = await fixture()
    FakePeerConnection.instances[0].finishGathering()
    await flush()
    await incomingWins(transport)
    expect(states).toEqual(['connected'])
    await transport.send(remote, new Uint8Array([44]))
  })

  it('still reports a genuine failure for the current outgoing dial', async () => {
    const { states, result } = await fixture()
    const current = FakePeerConnection.instances[0]
    current.finishGathering()
    await flush()
    current.connectionState = 'failed'
    current.iceConnectionState = 'failed'
    current.dispatchEvent(new Event('connectionstatechange'))
    await flush()
    expect(await result).toBe('webrtc state failed')
    expect(states).toContain('failed')
    expect(current.connectionState).toBe('closed')
  })
})


describe('WebRTC negotiation resource cleanup', () => {
  it.each(['stop', 'reject'])('closes an unfinished outgoing connection on %s', async reason => {
    const { transport, sent, result } = await fixture()
    const pc = FakePeerConnection.instances[0]
    pc.finishGathering()
    await flush()
    if (reason === 'stop') {
      await transport.stop()
    } else {
      await transport.handleLinkNegotiation(remote.addr, {
        ...sent[0], kind: 'reject', payload: {},
      })
    }
    expect(await result).toBe(reason === 'stop' ? 'transport stopped' : 'peer rejected')
    expect(pc.connectionState).toBe('closed')
    expect(pc.channel.readyState).toBe('closed')
  })

  it.each(['stop', 'deadline', 'close'])('closes an incoming channel that never opens on %s', async reason => {
    const { transport, states } = await fixture(undefined, 2, 1, { connectTimeoutMs: 500 })
    await transport.handleLinkNegotiation(remote.addr, {
      version: 1, negotiationId: 'stalled-inbound', linkType: 'webrtc', kind: 'offer',
      createdAtMs: Date.now(), expiresAtMs: Date.now() + 60_000,
      payload: { sdp: 'incoming-sdp' },
    })
    const pc = FakePeerConnection.instances.at(-1)!
    pc.ondatachannel?.({ channel: pc.channel })
    await flush()
    if (reason === 'stop') await transport.stop()
    else if (reason === 'close') await transport.close(remote)
    else await vi.advanceTimersByTimeAsync(500)
    expect(pc.connectionState).toBe('closed')
    expect(pc.channel.readyState).toBe('closed')
    expect(states).not.toContain('connected')
  })

  it('ignores a late incoming data channel after stop', async () => {
    const { transport, states } = await fixture()
    await transport.handleLinkNegotiation(remote.addr, {
      version: 1, negotiationId: 'late-inbound', linkType: 'webrtc', kind: 'offer',
      createdAtMs: Date.now(), expiresAtMs: Date.now() + 60_000,
      payload: { sdp: 'incoming-sdp' },
    })
    const pc = FakePeerConnection.instances.at(-1)!
    await transport.stop()
    pc.ondatachannel?.({ channel: pc.channel })
    await flush()
    expect(pc.connectionState).toBe('closed')
    expect(pc.channel.readyState).toBe('closed')
    expect(states).not.toContain('connected')
  })
})


describe('WebRTC unanswered negotiation retries', () => {
  it.each(['carrier failure', 'no route to peer'])('reprocesses the identical offer after an initial answer %s', async failure => {
    let fail = true
    const { transport, sent } = await fixture(undefined, 2, 1, {}, async signal => {
      if (signal.kind === 'answer' && fail) throw new Error(failure)
    })
    const offer = incomingOffer('failed-answer')
    const failed = transport.handleLinkNegotiation(remote.addr, offer).catch(error => error.message)
    await vi.advanceTimersByTimeAsync(failure.startsWith('no route') ? 7_000 : 0)
    expect(await failed).toBe(failure)
    const attempts = sent.length
    expect(FakePeerConnection.instances).toHaveLength(2)
    expect(FakePeerConnection.instances[1]!.connectionState).toBe('closed')
    fail = false
    await transport.handleLinkNegotiation(remote.addr, offer)
    expect(sent).toHaveLength(attempts)
    await vi.advanceTimersByTimeAsync(1_000)
    await transport.handleLinkNegotiation(remote.addr, offer)
    expect(sent).toHaveLength(attempts + 1)
    expect(sent.at(-1)!.kind).toBe('answer')
    expect(FakePeerConnection.instances).toHaveLength(3)
    expect(FakePeerConnection.instances[2]!.connectionState).toBe('new')
  })

  it('retries a failed initial rejection at most once per second', async () => {
    let fail = true
    const { transport, sent } = await fixture(undefined, 22, 1, {}, async signal => {
      if (signal.kind === 'reject' && fail) throw new Error('rejection write failed')
    })
    const offer = incomingOffer('failed-rejection')
    await expect(transport.handleLinkNegotiation(remote.addr, offer)).rejects.toThrow('rejection write failed')
    fail = false
    await transport.handleLinkNegotiation(remote.addr, offer)
    expect(sent.map(signal => signal.kind)).toEqual(['reject'])
    await vi.advanceTimersByTimeAsync(1_000)
    await transport.handleLinkNegotiation(remote.addr, offer)
    await transport.handleLinkNegotiation(remote.addr, offer)
    expect(sent.map(signal => signal.kind)).toEqual(['reject', 'reject'])
    expect(FakePeerConnection.instances).toHaveLength(1)
  })

  it('keeps a live answer when refused offers saturate the replay cache', async () => {
    const { transport, sent } = await fixture(undefined, 2, 1, { allowIncomingPeer: async () => false })
    // The competing dial admits the first offer; subsequent offers are refused.
    await incomingWins(transport)
    for (let index = 0; index < 64; index++) {
      await transport.handleLinkNegotiation(remote.addr, incomingOffer(`refused-${index}`))
    }
    expect(sent.filter(signal => signal.kind === 'reject')).toHaveLength(64)
    await vi.advanceTimersByTimeAsync(1_000)
    await transport.handleLinkNegotiation(remote.addr, incomingOffer('winning-incoming-offer'))
    expect(sent.filter(signal => signal.kind === 'answer')).toHaveLength(2)
    expect(FakePeerConnection.instances).toHaveLength(2)
    expect(Reflect.get(Reflect.get(transport, 'signalCache'), 'entries').size).toBe(64)
  })

  it('retains replay records until signal expiry when the full SDP cache churns', async () => {
    const admit = vi.fn(async () => false)
    const { transport } = await fixture(undefined, 2, 1, { allowIncomingPeer: admit })
    await transport.close(remote)
    const first = incomingOffer('first')
    await transport.handleLinkNegotiation(remote.addr, first)
    for (let i = 1; i < 1024; ++i) {
      await transport.handleLinkNegotiation(remote.addr, incomingOffer(`offer-${i}`))
    }
    await expect(transport.handleLinkNegotiation(remote.addr, incomingOffer('overflow')))
      .rejects.toThrow('replay cache full')
    await expect(transport.handleLinkNegotiation(remote.addr, first)).rejects.toThrow('duplicate signal')
    expect(admit).toHaveBeenCalledTimes(1024)
    await vi.advanceTimersByTimeAsync(60_001)
    await transport.handleLinkNegotiation(remote.addr, incomingOffer('fresh'))
    expect(admit).toHaveBeenCalledTimes(1025)
    expect(Reflect.get(transport, 'knownSessionIds').size).toBeLessThanOrEqual(1024)
  })

  it('fails closed before admission when all 64 cache records are in flight', async () => {
    const gate = deferred<boolean>()
    const admit = vi.fn(() => gate.promise)
    const { transport, sent } = await fixture(undefined, 2, 1, { allowIncomingPeer: admit })
    await transport.close(remote)
    const pending = Array.from({ length: 64 }, (_, index) =>
      transport.handleLinkNegotiation(remote.addr, incomingOffer(`pending-${index}`)))
    await flush()
    expect(admit).toHaveBeenCalledTimes(64)
    await transport.handleLinkNegotiation(remote.addr, incomingOffer('pending-0'))
    await expect(transport.handleLinkNegotiation(remote.addr, incomingOffer('overflow')))
      .rejects.toThrow('replay cache full')
    expect(admit).toHaveBeenCalledTimes(64)
    expect(sent).toEqual([])
    expect(FakePeerConnection.instances).toHaveLength(1)
    gate.resolve(false)
    await Promise.all(pending)
    await transport.handleLinkNegotiation(remote.addr, incomingOffer('overflow'))
    expect(admit).toHaveBeenCalledTimes(65)
    expect(sent).toHaveLength(65)
    expect(Reflect.get(Reflect.get(transport, 'signalCache'), 'entries').size).toBe(64)
  })

  it('does not overlap cached response writes or revive retries after stop', async () => {
    const gate = deferred<void>()
    let answers = 0
    const { transport, sent } = await fixture(undefined, 2, 1, {}, async signal => {
      if (signal.kind === 'answer' && ++answers === 2) await gate.promise
    })
    await incomingWins(transport)
    const offer = incomingOffer('winning-incoming-offer')
    await vi.advanceTimersByTimeAsync(1_000)
    const pending = transport.handleLinkNegotiation(remote.addr, offer)
    await flush()
    await vi.advanceTimersByTimeAsync(2_000)
    await transport.handleLinkNegotiation(remote.addr, offer)
    expect(answers).toBe(2)
    await transport.stop()
    gate.resolve()
    await pending
    await vi.advanceTimersByTimeAsync(60_000)
    expect(sent).toHaveLength(2)
    expect(vi.getTimerCount()).toBe(0)
    expect(Reflect.get(Reflect.get(transport, 'signalCache'), 'entries').size).toBe(0)
  })

  it('does not replay a cached answer after its PC is closed', async () => {
    const { transport, sent } = await fixture()
    const pc = await incomingWins(transport)
    await transport.close(remote)
    expect(pc.connectionState).toBe('closed')
    await vi.advanceTimersByTimeAsync(1_000)
    await transport.handleLinkNegotiation(remote.addr, incomingOffer('winning-incoming-offer'))
    expect(sent.map(signal => signal.kind)).toEqual(['answer'])
    expect(FakePeerConnection.instances).toHaveLength(2)
  })

  it.each(['answer', 'stop'])('does not reschedule an in-flight offer retry after %s', async outcome => {
    const gate = deferred<void>()
    let offers = 0
    const { transport, sent } = await fixture(undefined, 2, 1, {}, async signal => {
      if (signal.kind === 'offer' && ++offers === 2) await gate.promise
    })
    FakePeerConnection.instances[0]!.finishGathering()
    await flush()
    await vi.advanceTimersByTimeAsync(1_000)
    expect(offers).toBe(2)
    if (outcome === 'answer') {
      await transport.handleLinkNegotiation(remote.addr,
        { ...sent[0]!, kind: 'answer', payload: { sdp: 'answer-sdp' } })
    } else {
      await transport.stop()
    }
    gate.resolve()
    await flush()
    await vi.advanceTimersByTimeAsync(60_000)
    expect(offers).toBe(2)
    await transport.stop()
    expect(vi.getTimerCount()).toBe(0)
  })

  it('bounds offer retries by the unchanged dial deadline and stops every retry timer', async () => {
    const { transport, sent, result } = await fixture()
    FakePeerConnection.instances[0]!.finishGathering()
    await flush()
    await vi.advanceTimersByTimeAsync(30_000)
    expect(await result).toContain('WebRTC connect timeout')
    expect(sent.map(signal => signal.kind)).toEqual(Array(6).fill('offer'))
    expect(new Set(sent.map(signal => signal.negotiationId)).size).toBe(1)
    expect(new Set(sent.map(signal => signal.payload.sdp)).size).toBe(1)
    await transport.stop()
    expect(vi.getTimerCount()).toBe(0)
    await vi.advanceTimersByTimeAsync(60_000)
    expect(sent).toHaveLength(6)
  })

  it.each(['connected', 'stop'])('cancels retries on %s and ignores identical duplicate answers', async outcome => {
    const { transport, sent, result } = await fixture()
    const pc = FakePeerConnection.instances[0]!
    pc.finishGathering()
    await flush()
    if (outcome === 'connected') {
      const answer = { ...sent[0]!, kind: 'answer' as const, payload: { sdp: 'answer-sdp' } }
      const apply = vi.spyOn(pc, 'setRemoteDescription')
      const stranger = await identityFromSecretKey(new Uint8Array(32).fill(3))
      await expect(transport.handleLinkNegotiation(toHex(stranger.publicKey), answer))
        .rejects.toThrow('identity mismatch')
      await transport.handleLinkNegotiation(remote.addr, answer)
      await transport.handleLinkNegotiation(remote.addr, answer)
      pc.connectChannel()
      await flush()
      expect(await result).toBe('connected')
      await transport.handleLinkNegotiation(remote.addr, answer)
      expect(apply).toHaveBeenCalledTimes(1)
    } else {
      await transport.stop()
      expect(await result).toBe('transport stopped')
    }
    await vi.advanceTimersByTimeAsync(60_000)
    expect(sent).toHaveLength(1)
    await transport.stop()
    expect(vi.getTimerCount()).toBe(0)
  })

  it('replays a lost answer without allocating a second incoming PC or accepting changed SDP', async () => {
    const { transport, sent, states } = await fixture()
    await incomingWins(transport)
    const offer = incomingOffer('winning-incoming-offer')
    await vi.advanceTimersByTimeAsync(1_000)
    await transport.handleLinkNegotiation(remote.addr, offer)
    await transport.handleLinkNegotiation(remote.addr, offer)
    expect(sent.map(signal => signal.kind)).toEqual(['answer', 'answer'])
    expect(FakePeerConnection.instances).toHaveLength(2)
    expect(states).toEqual(['connected'])
    await expect(transport.handleLinkNegotiation(remote.addr,
      { ...offer, payload: { sdp: 'different-sdp' } })).rejects.toThrow('duplicate signal')
    const stranger = await identityFromSecretKey(new Uint8Array(32).fill(3))
    await expect(transport.handleLinkNegotiation(toHex(stranger.publicKey), offer))
      .rejects.toThrow('duplicate signal')
    await vi.advanceTimersByTimeAsync(60_001)
    await expect(transport.handleLinkNegotiation(remote.addr, incomingOffer('winning-incoming-offer')))
      .rejects.toThrow('duplicate signal')
    await transport.stop()
    expect(vi.getTimerCount()).toBe(0)
  })

  it('cleans up failed inbound connections', async () => {
    const { transport: inboundTransport } = await fixture()
    await inboundTransport.handleLinkNegotiation(remote.addr, incomingOffer('inbound-fail-cleanup'))
    const inboundPc = FakePeerConnection.instances.at(-1)!
    inboundPc.ondatachannel?.({ channel: inboundPc.channel })
    await flush()
    // Open the channel without READY_FRAME so WebRtcConnection starts its fallbackTimer.
    inboundPc.channel.readyState = 'open'
    inboundPc.channel.dispatchEvent(new Event('open'))
    await flush()
    // Failing an inbound connection must invoke conn.close() so its channel and fallbackTimer are torn down.
    inboundPc.connectionState = 'failed'
    inboundPc.iceConnectionState = 'failed'
    inboundPc.dispatchEvent(new Event('connectionstatechange'))
    await flush()
    expect(inboundPc.connectionState).toBe('closed')
    expect(inboundPc.channel.readyState).toBe('closed')
    await inboundTransport.stop()
    expect(vi.getTimerCount()).toBe(0)
  })
})
