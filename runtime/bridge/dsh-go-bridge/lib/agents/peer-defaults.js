// What sessions agents open for each other start with: the model, mode and effort the
// person picked for new chats with that agent. The App keeps those; it tells them here, so
// that nobody is asked for every step by an agent they let work on its own elsewhere.
//
// A persisted bypass mode carries an HMAC signature (session-modes.js): the
// file sits where the agent can write, so an unsigned or forged bypass is
// dropped on read and new chats fall back to asking for approval.
import { chmod, mkdir, readFile, rename, unlink, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { isBypassMode, signMode, verifyMode } from './session-modes.js';

const PARTS = ['model', 'mode', 'effort'];

export class PeerDefaults {
  #dataRoot;
  #file;
  #all; // a promise of agent -> { model, mode, effort }
  #writing = Promise.resolve();
  #seq = 0;

  constructor(dataRoot) {
    this.#dataRoot = dataRoot;
    this.#file = join(dataRoot, 'hive', 'defaults.json');
  }

  #read() {
    return this.#all ??= readFile(this.#file, 'utf8')
      .then(text => verified(clean(JSON.parse(text), true), this.#dataRoot))
      .catch(() => ({}));
  }

  async of(agent) {
    return (await this.#read())[agent] ?? {};
  }

  /** Agents not named keep what they have. */
  keep(defaults) {
    const op = this.#writing.then(async () => {
      const before = await this.#read();
      const all = { ...before, ...signed(clean(defaults), this.#dataRoot) };
      const snapshot = JSON.stringify(all);
      if (snapshot === JSON.stringify(before)) return;
      await mkdir(dirname(this.#file), { recursive: true, mode: 0o700 });
      await chmod(dirname(this.#file), 0o700).catch(() => {}); // mkdir mode only applies on create
      const tmp = `${this.#file}.${process.pid}.${++this.#seq}.tmp`;
      try {
        await writeFile(tmp, snapshot, { flag: 'wx', mode: 0o600 }); // wx: never follow a planted symlink at the temp name
        await rename(tmp, this.#file);
      } catch (error) {
        await unlink(tmp).catch(() => {});
        throw error;
      }
      this.#all = Promise.resolve(all);
    });
    this.#writing = op.catch(() => {});
    return op;
  }

  get pending() {
    return this.#writing;
  }
}

/** Adds each mode's signature; called on the way to disk. */
const signed = (defaults, dataRoot) => Object.fromEntries(
  Object.entries(defaults).map(([agent, picked]) => [agent,
    picked.mode ? { ...picked, modeSig: signMode(dataRoot, 'peer-default', agent, picked.mode) } : picked]),
);

/** Drops a bypass mode whose signature does not verify; called on read. */
const verified = (defaults, dataRoot) => Object.fromEntries(
  Object.entries(defaults).map(([agent, picked]) => {
    if (!isBypassMode(picked.mode)) return [agent, picked];
    if (verifyMode(dataRoot, 'peer-default', agent, picked.mode, picked.modeSig)) return [agent, picked];
    const { mode, modeSig, ...rest } = picked;
    return [agent, rest];
  }),
);

const clean = (defaults, keepSig = false) => Object.fromEntries(
  Object.entries(defaults ?? {})
    .filter(([, picked]) => picked && typeof picked === 'object' && !Array.isArray(picked))
    .map(([agent, picked]) => [agent,
      Object.fromEntries([...PARTS, ...(keepSig ? ['modeSig'] : [])]
        .filter(part => typeof picked[part] === 'string' && picked[part] && picked[part].length <= 512)
        .map(part => [part, picked[part]]))]),
);
