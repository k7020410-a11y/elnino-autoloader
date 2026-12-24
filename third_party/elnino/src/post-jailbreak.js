// Payload Manager handoff after a successful jailbreak. The bundled ELF is
// loaded from the offline AppCache and streamed as raw ELF bytes to elfldr's
// TCP listener on loopback port 9021.
const PLDMGR_ELF = 'pldmgr-ng_v0.7.8.elf';
const POST_JAILBREAK_DELAY_MS = 6000;
const ELFLDR_RETRIES = 50;
const ELFLDR_RETRY_MS = 200;
const ELF_TRANSFER_CHUNK = 0x10000;
const ELFLDR_PORT = 9021;

function sleep_ms(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function normalize_stream_chunk(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  throw new TypeError('ELF stream returned a non-byte chunk.');
}

function connect_elfldr() {
  return with_arena(() => {
    const sockaddr = malloc(16);
    write64(sockaddr, 0);
    write64(sockaddr + 8, 0);
    write8(sockaddr, 16);
    write8(sockaddr + 1, AF_INET);
    write16(sockaddr + 2, ((ELFLDR_PORT & 0xff) << 8) | ((ELFLDR_PORT >> 8) & 0xff));
    write32(sockaddr + 4, 0x0100007f); // 127.0.0.1

    const fd = native_syscall(SYSCALL.socket, [AF_INET, SOCK_STREAM, 0]);
    if (fd < 0n) throw new Error('socket failed: ' + to_hex(fd));

    try {
      const no_sigpipe = malloc(4);
      write32(no_sigpipe, 1);
      native_syscall(SYSCALL.setsockopt, [fd, SOL_SOCKET, SO_NOSIGPIPE, no_sigpipe, 4]);

      const result = native_syscall(SYSCALL.connect, [fd, sockaddr, 16]);
      if (result < 0n) throw new Error('connect failed: ' + to_hex(result));
      return Number(fd);
    } catch (error) {
      try { native_syscall(SYSCALL.close, [fd]); } catch (ignore) {}
      throw error;
    }
  });
}

function write_elf_bytes(fd, bytes, stream_offset) {
  let offset = 0;
  while (offset < bytes.length) {
    const length = Math.min(ELF_TRANSFER_CHUNK, bytes.length - offset);
    with_arena(() => {
      const data = malloc(length);
      write_buffer(data, bytes.subarray(offset, offset + length));

      let sent = 0;
      while (sent < length) {
        const written = native_syscall(SYSCALL.write, [fd, data + sent, length - sent]);
        if (written <= 0n) {
          throw new Error('ELF transfer failed after ' + (stream_offset + offset + sent) + ' bytes.');
        }
        const count = Number(written);
        if (!Number.isSafeInteger(count) || count > length - sent) {
          throw new Error('elfldr reported an invalid write length.');
        }
        sent += count;
      }
    });
    offset += length;
  }
  return offset;
}

async function read_elf_header(reader) {
  const header = new Uint8Array(4);
  const remainder = [];
  let filled = 0;

  while (filled < header.length) {
    const result = await reader.read();
    if (result.done) throw new Error(PLDMGR_ELF + ' is empty or truncated.');

    const chunk = normalize_stream_chunk(result.value);
    if (chunk.length === 0) continue;

    const take = Math.min(header.length - filled, chunk.length);
    header.set(chunk.subarray(0, take), filled);
    filled += take;
    if (take < chunk.length) remainder.push(chunk.subarray(take));
  }

  if (header[0] !== 0x7f || header[1] !== 0x45 || header[2] !== 0x4c || header[3] !== 0x46) {
    throw new Error(PLDMGR_ELF + ' is not an ELF binary.');
  }
  return { header, remainder };
}

async function connect_elfldr_when_ready() {
  for (let attempt = 0; attempt < ELFLDR_RETRIES; attempt++) {
    try {
      return connect_elfldr();
    } catch (error) {
      if (attempt + 1 >= ELFLDR_RETRIES) {
        throw new Error('elfldr did not become ready: ' + (error && error.message ? error.message : error));
      }
      await sleep_ms(ELFLDR_RETRY_MS);
    }
  }
  throw new Error('Could not connect to elfldr.');
}

async function post_jailbreak_handoff() {
  logger.info('Waiting 6 seconds for the jailbreak to settle before loading Payload Manager...');
  await sleep_ms(POST_JAILBREAK_DELAY_MS);

  logger.info('Streaming the cached Payload Manager to elfldr...');
  const response = await fetch(PLDMGR_ELF);
  if (!response.ok) throw new Error('Could not load cached ' + PLDMGR_ELF + '.');
  if (!response.body || typeof response.body.getReader !== 'function') {
    throw new Error('This WebKit does not support streaming the cached ELF; refusing a memory-heavy full-buffer fallback.');
  }

  const reader = response.body.getReader();
  let fd = -1;
  let total = 0;
  let complete = false;
  try {
    const { header, remainder } = await read_elf_header(reader);
    fd = await connect_elfldr_when_ready();

    total += write_elf_bytes(fd, header, total);
    for (const chunk of remainder) total += write_elf_bytes(fd, chunk, total);

    while (true) {
      const result = await reader.read();
      if (result.done) break;
      const chunk = normalize_stream_chunk(result.value);
      if (chunk.length > 0) total += write_elf_bytes(fd, chunk, total);
    }

    if (total < 4) throw new Error(PLDMGR_ELF + ' is empty or truncated.');
    complete = true;
    logger.info('Streamed ' + total + ' bytes of ' + PLDMGR_ELF + ' to elfldr.');
  } finally {
    if (!complete) {
      try { await reader.cancel(); } catch (ignore) {}
    }
    try { reader.releaseLock(); } catch (ignore) {}
    if (fd >= 0) {
      try { native_syscall(SYSCALL.close, [fd]); } catch (ignore) {}
    }
  }
}
