// Payload Manager handoff after a successful jailbreak. This mirrors the
// working ElNino Autoloader v0.1 browser-to-elfldr HTTP POST protocol.
const PLDMGR_ELF = 'pldmgr-ng_v0.7.8.elf';
const ELFLDR_HANDOFF_URL = 'http://127.0.0.1:9021/__wkal_handoff';
const ELFLDR_START_DELAY_MS = 500;
const ELFLDR_RETRIES = 50;
const ELFLDR_RETRY_MS = 200;

function sleep_ms(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

async function post_jailbreak_handoff() {
  logger.info('Waiting 500 ms for elfldr to start (ElNino v0.1 timing)...');
  await sleep_ms(ELFLDR_START_DELAY_MS);

  const response = await fetch(PLDMGR_ELF);
  if (!response.ok) throw new Error('Could not load cached ' + PLDMGR_ELF + '.');

  // Match v0.1: POST the exact cached ELF byte array to elfldr's localhost
  // handoff endpoint. This is a single HTTP transfer, not the raw TCP protocol.
  const payload = new Uint8Array(await response.arrayBuffer());
  if (payload.length < 4 || payload[0] !== 0x7f || payload[1] !== 0x45 ||
      payload[2] !== 0x4c || payload[3] !== 0x46) {
    throw new Error(PLDMGR_ELF + ' is empty, truncated, or not an ELF binary.');
  }

  let last_error = null;
  for (let attempt = 0; attempt < ELFLDR_RETRIES; attempt++) {
    try {
      const handoff = await fetch(ELFLDR_HANDOFF_URL, {
        method: 'POST',
        mode: 'cors',
        cache: 'no-store',
        headers: { 'Content-Type': 'text/plain' },
        body: payload,
      });
      if (!handoff.ok) {
        throw new Error('elfldr handoff returned HTTP ' + handoff.status + '.');
      }
      logger.info('Posted ' + payload.length + ' bytes of ' + PLDMGR_ELF +
        ' to elfldr using the v0.1 HTTP handoff.');
      return;
    } catch (error) {
      last_error = error;
      if (attempt + 1 < ELFLDR_RETRIES) await sleep_ms(ELFLDR_RETRY_MS);
    }
  }

  throw new Error('elfldr handoff failed after ' + ELFLDR_RETRIES + ' attempts: ' +
    (last_error && last_error.message ? last_error.message : last_error));
}
