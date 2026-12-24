// Payload Manager handoff after a successful jailbreak. The bundled ELF is
// loaded from the offline AppCache and streamed as raw ELF bytes to elfldr's
// TCP listener on loopback port 9021.
const PLDMGR_ELF = 'pldmgr-ng_v0.7.8.elf';
const ELFLDR_RETRIES = 50;
const ELFLDR_RETRY_MS = 200;
const ELF_TRANSFER_CHUNK = 0x10000;
const ELFLDR_PORT = 9021;

function sleep_ms(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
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

function stream_elf_to_elfldr(fd, bytes) {
  let offset = 0;
  while (offset < bytes.length) {
    const length = Math.min(ELF_TRANSFER_CHUNK, bytes.length - offset);
    with_arena(() => {
      const data = malloc(length);
      write_buffer(data, bytes.subarray(offset, offset + length));

      let sent = 0;
      while (sent < length) {
        const written = native_syscall(SYSCALL.write, [fd, data + sent, length - sent]);
        if (written <= 0n) throw new Error('ELF transfer failed after ' + (offset + sent) + ' bytes.');
        const count = Number(written);
        if (count > length - sent) throw new Error('elfldr reported an invalid write length.');
        sent += count;
      }
    });
    offset += length;
  }
}

async function post_jailbreak_handoff() {
  logger.info('Loading the cached Payload Manager and handing it to elfldr...');
  const response = await fetch(PLDMGR_ELF);
  if (!response.ok) throw new Error('Could not load cached ' + PLDMGR_ELF + '.');
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (bytes.length < 4 || bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46)
    throw new Error(PLDMGR_ELF + ' is not an ELF binary.');

  let fd = -1;
  for (let attempt = 0; attempt < ELFLDR_RETRIES; attempt++) {
    try {
      fd = connect_elfldr();
      break;
    } catch (error) {
      if (attempt + 1 >= ELFLDR_RETRIES) {
        throw new Error('elfldr did not become ready: ' + (error && error.message ? error.message : error));
      }
      await sleep_ms(ELFLDR_RETRY_MS);
    }
  }

  if (fd < 0) throw new Error('Could not connect to elfldr.');
  try {
    stream_elf_to_elfldr(fd, bytes);
    logger.info('Sent ' + bytes.length + ' bytes of ' + PLDMGR_ELF + ' to elfldr.');
  } finally {
    try { native_syscall(SYSCALL.close, [fd]); } catch (ignore) {}
  }
}
