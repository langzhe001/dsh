// Persistent per-session permission modes and bypass helpers.
// Remembers each session's chosen permission mode across eviction, close and resume,
// and defines which modes enable hub-side auto-approval fallback.
//
// The file lives where the agent itself can write (on the phone, inside the
// rootfs), so a bypass mode is only honoured from disk with a valid HMAC
// signature: a plain edit of session-modes.json / hive/defaults.json cannot
// escalate a session to bypass. Verification failure drops the entry and the
// session falls back to the default, approval-required mode. The key comes
// from DSH_GO_MODE_HMAC_KEY when the launcher injects one from the host app's
// secure storage; otherwise a random key file (0600) beside the data. That
// fallback stops naive or prompt-injected edits, not a determined same-UID
// agent that goes looking for the key -- a hard boundary needs the key held
// outside the guest (host secure storage) and only signatures crossing in.
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';

const MAX_ENTRIES = 200;
const BYPASS_MODES = new Set(['bypassPermissions', 'full-access', 'danger-full-access']);
const INTERACTIVE_TOOLS = new Set(['ExitPlanMode', 'AskUserQuestion']);

export const DEFAULT_MODE_OPTION = Object.freeze({ id: 'default', label: 'Default' });
export const SYNTHETIC_BYPASS_OPTION = Object.freeze({ id: 'bypassPermissions', label: 'Bypass permissions' });

export const isBypassMode = mode => typeof mode === 'string' && BYPASS_MODES.has(mode);

/** True only for regular tool permission prompts (never questions or plan approvals). */
export function isAutoApprovablePermission(request) {
  if (!request || typeof request.requestId !== 'string' || !request.requestId) return false;
  if (request.kind === 'plan' || request.kind === 'question') return false;
  if (INTERACTIVE_TOOLS.has(request.toolName) || INTERACTIVE_TOOLS.has(request.displayName)) return false;
  return true;
}

const keysByRoot = new Map();

/** The HMAC key signing persisted permission modes under [dataRoot]. */
export function modeSigningKey(dataRoot) {
  const injected = process.env.DSH_GO_MODE_HMAC_KEY?.trim();
  if (injected && injected.length >= 32) return injected;
  if (!dataRoot) {
    if (!keysByRoot.has('')) keysByRoot.set('', randomBytes(32).toString('hex'));
    return keysByRoot.get('');
  }
  const cached = keysByRoot.get(dataRoot);
  if (cached) return cached;
  const file = join(dataRoot, '.mode-hmac-key');
  const read = () => {
    const text = readFileSync(file, 'utf8').trim();
    if (!/^[0-9a-f]{64}$/.test(text)) throw new Error('mode signing key is malformed');
    try { chmodSync(file, 0o600); } catch { /* best effort tightening */ }
    return text;
  };
  let key;
  try {
    key = read();
  } catch {
    key = randomBytes(32).toString('hex');
    try {
      mkdirSync(dataRoot, { recursive: true, mode: 0o700 });
      writeFileSync(file, `${key}\n`, { mode: 0o600, flag: 'wx' });
    } catch {
      // Lost a creation race (or the root is unwritable): prefer the file's
      // key so other processes verify what this one signs.
      try { key = read(); } catch { /* ephemeral: bypass simply won't survive a restart */ }
    }
  }
  keysByRoot.set(dataRoot, key);
  return key;
}

/** Signature binding one persisted mode to its scope and owner id. */
export function signMode(dataRoot, scope, id, mode) {
  return createHmac('sha256', modeSigningKey(dataRoot))
    .update(`dsh-go-mode-v1\0${scope}\0${id}\0${mode}`)
    .digest('base64url');
}

/** Whether [sig] proves [mode] was persisted by the host, not edited in. */
export function verifyMode(dataRoot, scope, id, mode, sig) {
  if (typeof sig !== 'string' || !sig) return false;
  const expected = Buffer.from(signMode(dataRoot, scope, id, mode));
  const actual = Buffer.from(sig);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export class SessionModes {
  #dataRoot;
  #file;
  #loaded;
  #writing = Promise.resolve();
  #seq = 0;

  constructor(dataRoot) {
    this.#dataRoot = dataRoot;
    this.#file = dataRoot ? join(dataRoot, 'session-modes.json') : undefined;
  }

  #read() {
    return this.#loaded ??= (this.#file
      ? readFile(this.#file, 'utf8').then(text => parse(JSON.parse(text), this.#dataRoot)).catch(() => new Map())
      : Promise.resolve(new Map()));
  }

  async get(key) {
    return (await this.#read()).get(key)?.mode;
  }

  async set(key, mode) {
    if (typeof key !== 'string' || !key || typeof mode !== 'string' || !mode) return;
    const entries = await this.#read();
    entries.delete(key);
    entries.set(key, { mode });
    while (entries.size > MAX_ENTRIES) entries.delete(entries.keys().next().value);
    if (!this.#file) return;
    const signed = Object.fromEntries([...entries].map(([id, entry]) =>
      [id, { mode: entry.mode, sig: signMode(this.#dataRoot, 'session', id, entry.mode) }]));
    const snapshot = JSON.stringify(signed);
    const op = this.#writing.then(async () => {
      await mkdir(dirname(this.#file), { recursive: true, mode: 0o700 });
      const tmp = `${this.#file}.${process.pid}.${++this.#seq}.tmp`;
      await writeFile(tmp, snapshot, { mode: 0o600 });
      await rename(tmp, this.#file);
    });
    this.#writing = op.catch(() => {});
    await op;
  }

  get pending() {
    return this.#writing;
  }
}

function parse(raw, dataRoot) {
  const map = new Map();
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return map;
  for (const [key, entry] of Object.entries(raw)) {
    const mode = typeof entry === 'string' ? entry : entry?.mode;
    if (typeof mode !== 'string' || !mode || mode.length > 256) continue;
    // Unsigned or forged bypass never takes effect; the session asks again.
    if (isBypassMode(mode) && !verifyMode(dataRoot, 'session', key, mode, entry?.sig)) continue;
    map.set(key, { mode });
  }
  while (map.size > MAX_ENTRIES) map.delete(map.keys().next().value);
  return map;
}
