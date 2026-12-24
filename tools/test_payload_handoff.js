const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const SOURCE = fs.readFileSync('third_party/elnino/src/post-jailbreak.js', 'utf8');
const ELF_URL = 'pldmgr-ng_v0.7.8.elf';
const HANDOFF_URL = 'http://127.0.0.1:9021/__wkal_handoff';

function create_context(payload, options = {}) {
  const delays = [];
  const logs = [];
  const posts = [];
  let post_attempts = 0;
  let fetches = 0;
  const sandbox = {
    ArrayBuffer,
    Uint8Array,
    Promise,
    Error,
    logger: { info(message) { logs.push(String(message)); } },
    setTimeout(callback, milliseconds) {
      delays.push(milliseconds);
      Promise.resolve().then(callback);
      return 1;
    },
    async fetch(url, request = {}) {
      fetches++;
      if (url === ELF_URL) {
        assert.equal(Object.keys(request).length, 0, 'use the exact AppCache URL without options');
        return {
          ok: !options.payloadUnavailable,
          async arrayBuffer() {
            return payload.buffer.slice(payload.byteOffset, payload.byteOffset + payload.byteLength);
          },
        };
      }
      assert.equal(url, HANDOFF_URL, 'POST to v0.1 loopback endpoint');
      assert.equal(request.method, 'POST');
      assert.equal(request.mode, 'cors');
      assert.equal(request.cache, 'no-store');
      assert.equal(request.headers['Content-Type'], 'text/plain');
      const body = new Uint8Array(request.body);
      posts.push(Buffer.from(body));
      post_attempts++;
      if (post_attempts <= (options.failPosts || 0)) return { ok: false, status: 503 };
      return { ok: true, status: 200 };
    },
  };
  vm.createContext(sandbox);
  vm.runInContext(SOURCE, sandbox);
  return { sandbox, delays, logs, posts, state: () => ({ fetches, post_attempts }) };
}

(async () => {
  const payload = new Uint8Array(3713528);
  payload.set([0x7f, 0x45, 0x4c, 0x46]);
  for (let i = 4; i < payload.length; i++) payload[i] = (i * 31 + 17) & 0xff;

  const good = create_context(payload);
  await vm.runInContext('post_jailbreak_handoff()', good.sandbox);
  assert.deepEqual(good.delays, [500], 'use v0.1 startup delay, not the later 6-second delay');
  assert.equal(good.state().fetches, 2, 'fetch cached ELF once, then POST it');
  assert.equal(good.state().post_attempts, 1);
  assert.equal(good.posts.length, 1);
  assert.deepEqual(good.posts[0], Buffer.from(payload), 'the POST body must preserve every ELF byte');
  assert(good.logs.some(message => message.includes('Posted ' + payload.length + ' bytes')));

  const retry = create_context(payload, { failPosts: 2 });
  await vm.runInContext('post_jailbreak_handoff()', retry.sandbox);
  assert.deepEqual(retry.delays, [500, 200, 200], 'retry failed handoffs at the v0.1 interval');
  assert.equal(retry.state().post_attempts, 3);
  for (const body of retry.posts) {
    assert.deepEqual(body, Buffer.from(payload), 'every retry must send the exact same bytes');
  }

  const invalid = create_context(new Uint8Array([0, 1, 2, 3, 4, 5]));
  await assert.rejects(vm.runInContext('post_jailbreak_handoff()', invalid.sandbox), /not an ELF binary/);
  assert.equal(invalid.state().fetches, 1, 'invalid input must never be POSTed');
  assert.equal(invalid.posts.length, 0);

  const unavailable = create_context(payload, { payloadUnavailable: true });
  await assert.rejects(vm.runInContext('post_jailbreak_handoff()', unavailable.sandbox), /Could not load cached/);
  assert.equal(unavailable.state().fetches, 1, 'do not POST when the cached file is missing');

  console.log('Payload handoff checks passed: v0.1 500 ms delay, POST endpoint and headers, retries, ELF validation, and exact byte-for-byte request bodies.');
})().catch((error) => { console.error(error); process.exitCode = 1; });
