import { spawn, type ChildProcess } from "node:child_process";
import { createSocket } from "node:dgram";
import { once } from "node:events";
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { FipsNode, identityFromSecretKey, npubFromHex, toHex, type FipsIdentity } from "../../src/index.js";
import { LoopbackUdp } from "./loopbackUdp.js";

const upstreamBin = process.env.FIPS_UPSTREAM_BIN;
const upstreamEcho = process.env.FIPS_UPSTREAM_ECHO;
const upstreamClient = process.env.FIPS_UPSTREAM_CLIENT;
const requireUpstream = process.env.FIPS_RUN_UPSTREAM_INTEROP === "1";

const upstreamIt = upstreamBin || requireUpstream ? it : it.skip;
const echoIt = (upstreamBin && upstreamEcho) || requireUpstream ? it : it.skip;
const clientIt = (upstreamBin && upstreamClient) || requireUpstream ? it : it.skip;

interface ManagedProcess {
  child: ChildProcess;
  close: () => Promise<void>;
  assertAlive: (label: string) => void;
}

interface UpstreamDaemon {
  identity: FipsIdentity;
  npub: string;
  port: number;
  apiSock: string;
  controlSock: string;
  logPath: string;
  query: (command: string) => Promise<Record<string, unknown>>;
  readLog: () => string;
  close: () => Promise<void>;
}

function spawnLogged(
  command: string,
  args: string[],
  logPath: string,
  env: NodeJS.ProcessEnv = process.env,
): ManagedProcess {
  const fd = openSync(logPath, "w", 0o600);
  const child = spawn(command, args, { stdio: ["ignore", fd, fd], env });
  closeSync(fd);
  const exited = once(child, "exit");
  void exited.catch(() => {});
  return {
    child,
    assertAlive(label: string) {
      if (child.exitCode !== null || child.signalCode !== null) {
        const tail = existsSync(logPath) ? readFileSync(logPath, "utf8").slice(-4000) : "";
        throw new Error(`${label} exited early (code=${child.exitCode}, signal=${child.signalCode}):\n${tail}`);
      }
    },
    async close() {
      if (child.exitCode !== null || child.signalCode !== null) return;
      child.kill("SIGTERM");
      const force = setTimeout(() => child.kill("SIGKILL"), 5_000);
      try {
        await exited;
      } finally {
        clearTimeout(force);
      }
    },
  };
}

async function reserveUdpPort(): Promise<number> {
  const sock = createSocket("udp4");
  sock.bind(0, "127.0.0.1");
  await once(sock, "listening");
  const port = sock.address().port;
  await new Promise<void>((resolve) => {
    sock.close(() => resolve());
  });
  return port;
}

async function queryControl(socketPath: string, command: string): Promise<Record<string, unknown>> {
  const socket = createConnection(socketPath);
  socket.setTimeout(3_000, () => socket.destroy(new Error(`control timeout: ${command}`)));
  try {
    await once(socket, "connect");
    socket.write(`${JSON.stringify({ command })}\n`);
    let text = "";
    for await (const chunk of socket) {
      text += String(chunk);
      const newline = text.indexOf("\n");
      if (newline >= 0) {
        const reply = JSON.parse(text.slice(0, newline)) as { status: string; data?: Record<string, unknown> };
        expect(reply.status, JSON.stringify(reply)).toBe("ok");
        return reply.data ?? {};
      }
    }
    throw new Error(`control socket closed without reply for ${command}`);
  } finally {
    socket.destroy();
  }
}

async function startUpstreamDaemon(opts: {
  dir: string;
  name: string;
  secretByte: number;
  multipath: boolean;
  afterMessages?: number;
  nativeApi?: boolean;
  peers?: Array<{ npub: string; port: number }>;
  logDir: string;
}): Promise<UpstreamDaemon> {
  if (!upstreamBin) throw new Error("FIPS_UPSTREAM_BIN must be set when FIPS_RUN_UPSTREAM_INTEROP=1");
  const secretHex = opts.secretByte.toString(16).padStart(2, "0").repeat(32);
  const identity = await identityFromSecretKey(new Uint8Array(32).fill(opts.secretByte));
  const npub = npubFromHex(toHex(identity.xOnlyPubkey));
  const port = await reserveUdpPort();
  const nodeDir = join(opts.dir, opts.name);
  mkdirSync(nodeDir, { recursive: true, mode: 0o700 });
  const keyPath = join(nodeDir, "fips.key");
  writeFileSync(keyPath, `${secretHex}\n`, { mode: 0o600 });
  const controlSock = join(nodeDir, "c.sock");
  const apiSock = join(nodeDir, "a.sock");
  const configPath = join(nodeDir, "fips.yaml");
  const logPath = join(opts.logDir, `${opts.name}.log`);

  const peerYaml = opts.peers?.length
    ? `peers:\n${opts.peers.map((peer) => (
      `  - npub: '${peer.npub}'\n    addresses:\n      - transport: udp\n        addr: '127.0.0.1:${peer.port}'\n`
    )).join("")}`
    : "";

  const nativeApiYaml = opts.nativeApi
    ? `  native_api:\n    enabled: true\n    socket_path: '${apiSock}'\n`
    : "";

  const yaml = [
    "node:",
    "  rekey:",
    `    after_messages: ${opts.afterMessages ?? 65536}`,
    "  path:",
    `    enabled: ${opts.multipath}`,
    "  identity:",
    "    persistent: true",
    "  control:",
    "    enabled: true",
    `    socket_path: '${controlSock}'`,
    nativeApiYaml.trimEnd(),
    "  rendezvous:",
    "    nostr:",
    "      enabled: false",
    "    lan:",
    "      enabled: false",
    "tun:",
    "  enabled: false",
    "dns:",
    "  enabled: false",
    "transports:",
    "  udp:",
    `    bind_addr: '127.0.0.1:${port}'`,
    "    mtu: 1472",
    peerYaml.trimEnd(),
    "",
  ].filter((line, idx, arr) => line !== "" || idx === arr.length - 1).join("\n");

  writeFileSync(configPath, yaml, { mode: 0o600 });
  const proc = spawnLogged(upstreamBin, ["--config", configPath], logPath, {
    ...process.env,
    RUST_LOG: "debug",
  });

  try {
    const deadline = Date.now() + 15_000;
    while (true) {
      proc.assertAlive(opts.name);
      if (existsSync(controlSock) && (!opts.nativeApi || existsSync(apiSock))) break;
      if (Date.now() > deadline) {
        throw new Error(`${opts.name} socket startup timed out:\n${existsSync(logPath) ? readFileSync(logPath, "utf8").slice(-4000) : ""}`);
      }
      await new Promise((resolve) => { setTimeout(resolve, 25); });
    }
  } catch (error) {
    await proc.close();
    throw error;
  }

  return {
    identity,
    npub,
    port,
    apiSock,
    controlSock,
    logPath,
    query: (command) => queryControl(controlSock, command),
    readLog: () => (existsSync(logPath) ? readFileSync(logPath, "utf8") : ""),
    close: () => proc.close(),
  };
}

async function startUpstreamEcho(apiSock: string, port: number, logPath: string): Promise<ManagedProcess> {
  if (!upstreamEcho) throw new Error("FIPS_UPSTREAM_ECHO must be set when FIPS_RUN_UPSTREAM_INTEROP=1");
  const proc = spawnLogged(upstreamEcho, [apiSock, String(port)], logPath);
  try {
    await vi.waitFor(() => {
      proc.assertAlive("upstream-echo");
      expect(readFileSync(logPath, "utf8")).toContain(`holding port ${port}`);
    }, { timeout: 10_000, interval: 25 });
  } catch (error) {
    await proc.close();
    throw error;
  }
  return proc;
}

function makeWorkDirs(label: string): { dir: string; logDir: string; cleanup: () => void } {
  // Keep Unix socket paths well below macOS's 104-byte SUN_LEN limit
  // (upstream also binds `<stem>-ipv6tun.<ext>` beside `control.sock`).
  const base = existsSync("/tmp") ? "/tmp" : tmpdir();
  const dir = mkdtempSync(join(base, "fu-"));
  const retained = process.env.FIPS_INTEROP_LOG_DIR;
  const logDir = retained ? join(retained, `fips-ts-${label}`) : dir;
  mkdirSync(logDir, { recursive: true });
  return {
    dir,
    logDir,
    cleanup: () => {
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

describe("unmodified upstream jmcorgan/fips interoperability", () => {
  upstreamIt("peers with multipath enabled and routes FSP datagrams between two fips-ts nodes", async () => {
    const work = makeWorkDirs("transit-ts-pair");
    let daemon: UpstreamDaemon | undefined;
    const nodes: FipsNode[] = [];
    const errors: string[] = [];
    try {
      daemon = await startUpstreamDaemon({
        dir: work.dir,
        name: "upstream-router",
        secretByte: 0x41,
        multipath: true,
        logDir: work.logDir,
      });

      const [idA, idB] = await Promise.all([0x42, 0x43].map((b) => identityFromSecretKey(new Uint8Array(32).fill(b))));
      const transportA = new LoopbackUdp(toHex(daemon.identity.publicKey), daemon.port);
      const transportB = new LoopbackUdp(toHex(daemon.identity.publicKey), daemon.port);
      const nodeA = new FipsNode({ identity: idA, transports: [transportA], routingMode: "tree" });
      const nodeB = new FipsNode({ identity: idB, transports: [transportB], routingMode: "tree" });
      nodes.push(nodeA, nodeB);
      nodeA.on("error", (ev) => errors.push(`A: ${String((ev as { err: Error }).err)}`));
      nodeB.on("error", (ev) => errors.push(`B: ${String((ev as { err: Error }).err)}`));

      const received: string[] = [];
      nodeA.registerService(4701, ({ payload }) => {
        received.push(new TextDecoder().decode(payload));
      });
      nodeB.registerService(4702, ({ payload, reply }) => reply(payload));

      await Promise.all([nodeA.start(), nodeB.start()]);
      await Promise.all([
        nodeA.connect({ transport: transportA.type, addr: transportA.key }),
        nodeB.connect({ transport: transportB.type, addr: transportB.key }),
      ]);

      await vi.waitFor(async () => {
        const peers = await daemon!.query("show_peers");
        const list = (peers.peers as Array<{ connectivity?: string }>) ?? [];
        expect(list.filter((p) => p.connectivity === "connected")).toHaveLength(2);
      }, { timeout: 10_000, interval: 50 });

      for (let seq = 0; seq < 8; seq++) {
        const text = `ts-via-upstream-transit-${seq}`;
        await nodeA.sendDatagram({
          dst: toHex(idB.publicKey),
          srcPort: 4701,
          dstPort: 4702,
          payload: new TextEncoder().encode(text),
        });
        await vi.waitFor(() => {
          expect(received, errors.join("\n")).toContain(text);
        }, { timeout: 10_000, interval: 25 });
      }

      const acl = await daemon.query("show_acl");
      expect(acl.barred ?? []).toEqual([]);
      expect(errors).toEqual([]);
    } finally {
      await Promise.all(nodes.map((node) => node.stop()));
      await daemon?.close();
      work.cleanup();
    }
  }, 45_000);

  echoIt("exchanges direct FSP service datagrams with unmodified upstream native-echo", async () => {
    const work = makeWorkDirs("direct-echo");
    let daemon: UpstreamDaemon | undefined;
    let echo: ManagedProcess | undefined;
    let node: FipsNode | undefined;
    const errors: string[] = [];
    try {
      daemon = await startUpstreamDaemon({
        dir: work.dir,
        name: "upstream-daemon",
        secretByte: 0x51,
        multipath: true,
        nativeApi: true,
        logDir: work.logDir,
      });
      echo = await startUpstreamEcho(daemon.apiSock, 4600, join(work.logDir, "upstream-echo.log"));

      const id = await identityFromSecretKey(new Uint8Array(32).fill(0x52));
      const transport = new LoopbackUdp(toHex(daemon.identity.publicKey), daemon.port);
      node = new FipsNode({ identity: id, transports: [transport], routingMode: "tree" });
      node.on("error", (ev) => errors.push(String((ev as { err: Error }).err)));

      const received: string[] = [];
      node.registerService(4601, ({ payload }) => {
        received.push(new TextDecoder().decode(payload));
      });

      await node.start();
      await node.connect({ transport: transport.type, addr: transport.key });

      for (let seq = 0; seq < 32; seq++) {
        const text = `fips-ts-direct-upstream-${seq}`;
        await node.sendDatagram({
          dst: toHex(daemon.identity.publicKey),
          srcPort: 4601,
          dstPort: 4600,
          payload: new TextEncoder().encode(text),
        });
        await vi.waitFor(() => {
          expect(received.length, errors.join("\n")).toBe(seq + 1);
        }, { timeout: 12_000, interval: 20 });
        expect(received[seq]).toBe(text);
      }

      const acl = await daemon.query("show_acl");
      expect(acl.barred ?? []).toEqual([]);
      expect(errors).toEqual([]);
    } finally {
      await node?.stop();
      await echo?.close();
      await daemon?.close();
      work.cleanup();
    }
  }, 60_000);

  clientIt("serves direct upstream-initiated FSP session and rekey with multipath enabled", async () => {
    if (!upstreamClient) throw new Error("FIPS_UPSTREAM_CLIENT must be set when FIPS_RUN_UPSTREAM_INTEROP=1");
    const work = makeWorkDirs("upstream-initiates");
    let daemon: UpstreamDaemon | undefined;
    let client: ManagedProcess | undefined;
    let node: FipsNode | undefined;
    const errors: string[] = [];
    try {
      daemon = await startUpstreamDaemon({
        dir: work.dir,
        name: "upstream-daemon",
        secretByte: 0x61,
        multipath: true,
        afterMessages: 16,
        nativeApi: true,
        logDir: work.logDir,
      });

      const id = await identityFromSecretKey(new Uint8Array(32).fill(0x62));
      const localNpub = npubFromHex(toHex(id.xOnlyPubkey));
      const transport = new LoopbackUdp(toHex(daemon.identity.publicKey), daemon.port);
      node = new FipsNode({ identity: id, transports: [transport], routingMode: "tree" });
      node.on("error", (ev) => errors.push(String((ev as { err: Error }).err)));

      let echoed = 0;
      node.registerService(4601, async ({ payload, reply }) => {
        echoed++;
        await reply(payload);
      });

      await node.start();
      await node.connect({ transport: transport.type, addr: transport.key });
      await vi.waitFor(async () => {
        const peers = await daemon!.query("show_peers");
        const list = (peers.peers as Array<{ connectivity?: string }>) ?? [];
        expect(list.filter((p) => p.connectivity === "connected")).toHaveLength(1);
      }, { timeout: 10_000, interval: 50 });

      const clientLog = join(work.logDir, "upstream-client.log");
      client = spawnLogged(upstreamClient, [daemon.apiSock, localNpub], clientLog);
      const [code] = await once(client.child, "exit");
      expect(code, readFileSync(clientLog, "utf8")).toBe(0);
      expect(echoed).toBe(64);
      expect(daemon.readLog()).toContain("FSP rekey cutover complete (initiator)");
      expect(errors).toEqual([]);
    } finally {
      await client?.close();
      await node?.stop();
      await daemon?.close();
      work.cleanup();
    }
  }, 60_000);

  echoIt("routes fips-ts-initiated FSP datagrams through an unmodified upstream transit router", async () => {
    const work = makeWorkDirs("upstream-routed-ts-init");
    let target: UpstreamDaemon | undefined;
    let router: UpstreamDaemon | undefined;
    let echo: ManagedProcess | undefined;
    let node: FipsNode | undefined;
    const errors: string[] = [];
    try {
      target = await startUpstreamDaemon({
        dir: work.dir,
        name: "upstream-target",
        secretByte: 0x71,
        multipath: false,
        nativeApi: true,
        logDir: work.logDir,
      });
      echo = await startUpstreamEcho(target.apiSock, 4600, join(work.logDir, "upstream-echo.log"));
      router = await startUpstreamDaemon({
        dir: work.dir,
        name: "upstream-router",
        secretByte: 0x72,
        multipath: false,
        peers: [{ npub: target.npub, port: target.port }],
        logDir: work.logDir,
      });

      await vi.waitFor(async () => {
        const peers = await router!.query("show_peers");
        const list = (peers.peers as Array<{ connectivity?: string }>) ?? [];
        expect(list.filter((p) => p.connectivity === "connected")).toHaveLength(1);
      }, { timeout: 10_000, interval: 50 });

      const id = await identityFromSecretKey(new Uint8Array(32).fill(0x73));
      const transport = new LoopbackUdp(toHex(router.identity.publicKey), router.port);
      node = new FipsNode({ identity: id, transports: [transport], routingMode: "tree" });
      node.on("error", (ev) => errors.push(String((ev as { err: Error }).err)));

      const received: string[] = [];
      node.registerService(4601, ({ payload }) => {
        received.push(new TextDecoder().decode(payload));
      });

      await node.start();
      await node.connect({ transport: transport.type, addr: transport.key });

      for (let seq = 0; seq < 32; seq++) {
        const text = `fips-ts-routed-upstream-${seq}`;
        await node.sendDatagram({
          dst: toHex(target.identity.publicKey),
          srcPort: 4601,
          dstPort: 4600,
          payload: new TextEncoder().encode(text),
        });
        await vi.waitFor(() => {
          expect(received.length, errors.join("\n")).toBe(seq + 1);
        }, { timeout: 12_000, interval: 20 });
        expect(received[seq]).toBe(text);
      }

      const targetPeers = await target.query("show_peers");
      const targetPeerList = (targetPeers.peers as Array<{ npub?: string; connectivity?: string }>) ?? [];
      expect(targetPeerList.some((p) => p.npub === npubFromHex(toHex(id.xOnlyPubkey)) && p.connectivity === "connected")).toBe(false);
      expect(errors).toEqual([]);
    } finally {
      await node?.stop();
      await echo?.close();
      await router?.close();
      await target?.close();
      work.cleanup();
    }
  }, 60_000);

  clientIt("routes upstream-initiated FSP session and rekey through an unmodified upstream transit router", async () => {
    if (!upstreamClient) throw new Error("FIPS_UPSTREAM_CLIENT must be set when FIPS_RUN_UPSTREAM_INTEROP=1");
    const work = makeWorkDirs("upstream-routed-rekey");
    let target: UpstreamDaemon | undefined;
    let router: UpstreamDaemon | undefined;
    let client: ManagedProcess | undefined;
    let node: FipsNode | undefined;
    const errors: string[] = [];
    try {
      target = await startUpstreamDaemon({
        dir: work.dir,
        name: "upstream-target",
        secretByte: 0x81,
        multipath: false,
        afterMessages: 16,
        nativeApi: true,
        logDir: work.logDir,
      });
      router = await startUpstreamDaemon({
        dir: work.dir,
        name: "upstream-router",
        secretByte: 0x82,
        multipath: false,
        peers: [{ npub: target.npub, port: target.port }],
        logDir: work.logDir,
      });

      const id = await identityFromSecretKey(new Uint8Array(32).fill(0x83));
      const localNpub = npubFromHex(toHex(id.xOnlyPubkey));
      const transport = new LoopbackUdp(toHex(router.identity.publicKey), router.port);
      node = new FipsNode({ identity: id, transports: [transport], routingMode: "tree" });
      node.on("error", (ev) => errors.push(String((ev as { err: Error }).err)));

      let echoed = 0;
      node.registerService(4601, async ({ payload, reply }) => {
        echoed++;
        await reply(payload);
      });

      await node.start();
      await node.connect({ transport: transport.type, addr: transport.key });
      await vi.waitFor(async () => {
        const peers = await router!.query("show_peers");
        const list = (peers.peers as Array<{ connectivity?: string }>) ?? [];
        expect(list.filter((p) => p.connectivity === "connected")).toHaveLength(2);
      }, { timeout: 10_000, interval: 50 });
      // Wait for Bloom filters and spanning tree state to converge across router -> target.
      await new Promise((resolve) => { setTimeout(resolve, 2_500); });

      const clientLog = join(work.logDir, "upstream-client.log");
      client = spawnLogged(upstreamClient, [target.apiSock, localNpub], clientLog);
      const [code] = await once(client.child, "exit");
      expect(code, readFileSync(clientLog, "utf8")).toBe(0);
      expect(echoed).toBe(64);
      expect(target.readLog()).toContain("FSP rekey cutover complete (initiator)");
      const targetPeers = await target.query("show_peers");
      const targetPeerList = (targetPeers.peers as Array<{ npub?: string; connectivity?: string }>) ?? [];
      expect(targetPeerList.some((p) => p.npub === localNpub && p.connectivity === "connected")).toBe(false);
      expect(errors).toEqual([]);
    } finally {
      await client?.close();
      await node?.stop();
      await router?.close();
      await target?.close();
      work.cleanup();
    }
  }, 60_000);
});
