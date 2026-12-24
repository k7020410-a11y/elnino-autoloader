const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const SOURCE = fs.readFileSync('third_party/elnino/src/post-jailbreak.js', 'utf8');
const ELF_URL = 'pldmgr-ng_v0.7.8.elf';

function split_bytes(bytes, sizes) {
  const chunks = [];
  let offset = 0;
  for (const size of sizes) {
    if (offset >= bytes.length) break;
    const end = Math.min(bytes.length, offset + size);
    chunks.push(bytes.subarray(offset, end));
    offset = end;
  }
  if (offset < bytes.length) chunks.push(bytes.subarray(offset));
  return chunks;
}

function create_context(payload, options = {}) {
  const chunks = split_bytes(payload, options.chunkSizes || [1, 2, 1, 17, 70000, 80000]);
  const memory = new Map();
  const received = [];
  const delays = [];
  const logs = [];
  let nextAddress = 0x100000;
  let chunkIndex = 0;
  let waited = false;
  let connects = 0;
  let closes = 0;
  let cancels = 0;
  let released = 0;
  let maxNativeWrite = 0;

  const reader = {
    async read() {
      if (chunkIndex >= chunks.length) return { done: true, value: undefined };
      return { done: false, value: chunks[chunkIndex++] };
    },
    async cancel() { cancels++; },
    releaseLock() { released++; },
  };

  const sandbox = {
    ArrayBuffer,
    Uint8Array,
    ArrayBufferView: ArrayBuffer.isView,
    Error,
    Math,
    Number,
    Promise,
    TypeError,
    AF_INET: 2,
    SOCK_STREAM: 1,
    SOL_SOCKET: 0xffff,
    SO_NOSIGPIPE: 0x800,
    SYSCALL: { socket: 0x61, write: 0x4, close: 0x6, connect: 0x62, setsockopt: 0x69 },
    logger: { info(message) { logs.push(String(message)); } },
    setTimeout(callback, milliseconds) {
      delays.push(milliseconds);
      if (milliseconds === 6000) waited = true;
      Promise.resolve().then(callback);
      return 1;
    },
    fetch: async (url) => {
      assert.equal(url, ELF_URL, 'must fetch the locally cached ELF');
      assert.equal(waited, true, 'must wait 6 seconds before fetching');
      if (options.noStream) return { ok: true, body: null };
      return { ok: true, body: { getReader: () => reader } };
    },
    with_arena(callback) { return callback(); },
    malloc(length) {
      const address = nextAddress;
      nextAddress += length + 16;
      return address;
    },
    write8() {},
    write16() {},
    write32() {},
    write64() {},
    write_buffer(address, bytes) {
      assert(bytes.length <= 0x10000, 'native arena copies must stay within 64 KiB');
      for (let i = 0; i < bytes.length; i++) memory.set(address + i, bytes[i]);
    },
    to_hex(value) { return String(value); },
    native_syscall(id, args) {
      if (id === 0x61) return 7n;
      if (id === 0x69) return 0n;
      if (id === 0x62) {
        assert.equal(waited, true, 'must wait 6 seconds before connecting');
        connects++;
        return 0n;
      }
      if (id === 0x4) {
        const [fd, address, length] = args;
        assert.equal(fd, 7);
        const amount = Math.min(length, 8191); // exercise partial TCP writes
        maxNativeWrite = Math.max(maxNativeWrite, amount);
        for (let i = 0; i < amount; i++) received.push(memory.get(address + i));
        return BigInt(amount);
      }
      if (id === 0x6) {
        closes++;
        return 0n;
      }
      throw new Error('unexpected syscall: ' + id);
    },
  };

  vm.createContext(sandbox);
  vm.runInContext(SOURCE, sandbox);
  return {
    sandbox,
    received,
    delays,
    logs,
    state: () => ({ waited, connects, closes, cancels, released, maxNativeWrite }),
  };
}

(async () => {
  const payload = new Uint8Array(150321);
  payload.set([0x7f, 0x45, 0x4c, 0x46]);
  for (let i = 4; i < payload.length; i++) payload[i] = (i * 31 + 17) & 0xff;

  const good = create_context(payload);
  await vm.runInContext('post_jailbreak_handoff()', good.sandbox);
  assert.deepEqual(Buffer.from(good.received), Buffer.from(payload), 'the full ELF stream must arrive byte-for-byte');
  assert.deepEqual(good.delays, [6000], 'handoff must have one 6-second post-jailbreak delay');
  assert.deepEqual(good.state().connects, 1);
  assert.deepEqual(good.state().closes, 1);
  assert.deepEqual(good.state().cancels, 0);
  assert.deepEqual(good.state().released, 1);
  assert(good.state().maxNativeWrite <= 0x10000);
  assert(good.logs.some(message => message.includes('Streamed ' + payload.length + ' bytes')));

  const invalid = new Uint8Array([0, 1, 2, 3, 4, 5]);
  const bad = create_context(invalid);
  await assert.rejects(vm.runInContext('post_jailbreak_handoff()', bad.sandbox), /not an ELF binary/);
  assert.equal(bad.state().connects, 0, 'invalid data must never be sent to elfldr');
  assert.equal(bad.state().cancels, 1, 'failed streams must be cancelled');

  const unsupported = create_context(payload, { noStream: true });
  await assert.rejects(vm.runInContext('post_jailbreak_handoff()', unsupported.sandbox), /does not support streaming/);
  assert.equal(unsupported.state().connects, 0, 'unsupported streaming must fail safely before opening elfldr');

  console.log('Payload handoff checks passed: 6-second delay, streamed chunks, partial TCP writes, exact bytes, and failure handling.');
})().catch((error) => { console.error(error); process.exitCode = 1; });
