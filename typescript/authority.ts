import { advance, initialState, verifiedHistoryPage, type OwnerState } from "./owners.js";
import { check, digest, encode, record, signed, signingID, utf8 } from "./proof.js";

export function relayURL(origin: string) {
  const u = new URL(origin);
  const local = u.hostname === "localhost" || u.hostname === "[::1]" || /^127(?:\.[0-9]+){3}$/.test(u.hostname);
  if (u.href !== u.origin + "/" || !(u.protocol === "https:" || u.protocol === "http:" && local))
    throw Error("expected HTTPS origin or local HTTP");
  return u.origin + "/relay/v1";
}

type Read = (path: string, signal?: AbortSignal) => Promise<unknown>;
export type Permission = (post: string, writer: string, nonce: string, textOnly: boolean) => Promise<boolean>;
interface Pin { genesis: string; height: number; head: string }
type PostPolicy = Pick<OwnerState, "independent" | "locked" | "paired" | "writers" | "bots">;
interface Log {
  state: OwnerState;
  permits: Map<string, string>;
  archive: Map<string, PostPolicy>;
}

async function allows(log: Log, post: string, writer: string, nonce: string, textOnly: boolean) {
  if (log.permits.has(post)) return log.permits.get(post) === writer;
  const prefix = nonce.slice(0, 32);
  const archived = log.archive.get(prefix + await digest(utf8.encode(post + writer)));
  if (!archived && !(log.state.archiveHead ?? log.state.head).startsWith(prefix)) return false;
  const policy = archived ?? log.state;
  if (!policy.independent || policy.locked) return false;
  if (policy.bots.includes(writer)) return textOnly;
  return policy.paired.includes(writer) && policy.writers.includes(writer);
}

async function append(log: Log, block: unknown) {
  const previous = log.state;
  const {state, permits, writer, archive, checkpoint} = await advance(previous, block);
  for (const post of permits) {
    check(!log.permits.has(post));
    log.permits.set(post, writer);
  }
  // Archive membership binds an exact post and signer to the previous policy.
  const prefix = (previous.archiveHead ?? previous.head).slice(0, 32);
  const {independent, locked, paired, writers, bots} = previous;
  const policy = {independent, locked, paired, writers, bots};
  for (const proof of archive) {
    check(!checkpoint || !log.archive.has(prefix + proof));
    log.archive.set(prefix + proof, policy);
  }
  log.state = state;
}

export class Authority {
  private readonly pins = new Map<string, Pin>();
  private readonly versions = new Map<string, {version: number; locked: boolean}>();
  private lastLog?: Log;

  constructor(private readonly read: Read) {}

  // Keep one log for pagination. Copy it before extending, and recheck the
  // trusted authority on every page, even when there are no new decisions.
  private async deviceLog(initial: OwnerState, history: Set<string>): Promise<Log> {
    const {account} = initial;
    const pin = this.pins.get(account);
    check(pin?.genesis === initial.head);
    const cached = this.lastLog;
    let log: Log = cached?.state.account === account && cached.state.head === pin.head
      ? cached
      : {state: initial, permits: new Map([...history].map(id => [id, account])), archive: new Map()};
    const signal = AbortSignal.timeout(60_000);
    for (;;) {
      signal.throwIfAborted();
      const {height, head} = log.state;
      check(height !== pin.height || head === pin.head);
      const reply = await this.read("/owners/" + account + "?height=" + (height + 1), signal);
      record(reply);
      if (reply.record === undefined) {
        check(Array.isArray(reply.pending) && reply.setup === undefined && height >= pin.height);
        break;
      }
      if (log === cached)
        log = {state: cached.state, permits: new Map(cached.permits), archive: new Map(cached.archive)};
      await append(log, reply.record);
    }
    const tip = await this.read("/visibility/" + account, signal);
    record(tip);
    const s = log.state;
    check(tip.head === s.head && tip.version === s.version && tip.locked === s.locked);
    // A parallel reader may have rechecked the same tip. Only a different
    // verified chain position makes this in-flight result stale.
    const current = this.pins.get(account);
    check(current && (current.head === pin.head || current.head === s.head));
    this.pins.set(account, {genesis: initial.head, height: s.height, head: s.head});
    this.lastLog = log;
    return log;
  }

  // This closure is scoped to one author and one page. It checks each writer
  // separately and only replays decisions if a non-root signature appears.
  async permission(account: string, publishing?: number): Promise<Permission> {
    const owners = await this.read("/owners/" + account + "?height=0");
    record(owners);
    if (owners.record !== undefined) {
      const {state, history, historyPages} = await initialState(account, owners.record);
      const pinned = this.pins.get(account);
      check(!pinned || pinned.genesis === state.head);
      if (!pinned) this.pins.set(account, {genesis: state.head, height: 0, head: state.head});
      check(publishing === undefined);
      let log: Promise<Log> | undefined;
      const verified = new Map<number, Set<string>>();
      return async (post, writer, nonce, textOnly) => {
        if (writer === account) {
          if (!historyPages) return history.has(post);
          const index = historyPages.findIndex(([end]) => post <= end);
          if (index < 0) return false;
          let page = verified.get(index);
          if (!page) {
            const ids = await this.read("/owners/" + account + "?height=0&historyPage=" + index);
            page = await verifiedHistoryPage(historyPages, index, ids);
            verified.set(index, page);
          }
          return page.has(post);
        }
        log ??= this.deviceLog(state, history);
        return allows(await log, post, writer, nonce, textOnly);
      };
    }
    check(Array.isArray(owners.pending) && !owners.pending.length && owners.setup === undefined);
    const visibility = await this.read("/visibility/" + account);
    record(visibility);
    const {version, locked, head, record: packet} = visibility;
    check(head === undefined && typeof locked === "boolean" && typeof version === "number" &&
      Number.isSafeInteger(version) && version >= 0);
    if (version === 0) check(!locked && packet === undefined);
    else {
      const fields = ["komorebi/visibility/v1", account, version, locked];
      record(packet);
      check(packet.wire === JSON.stringify(fields) && await signingID(packet.key) === account);
      signed(packet.key, packet.signature, encode(fields));
    }
    check(!this.pins.has(account));
    const previous = this.versions.get(account);
    check(!previous || version > previous.version || (version === previous.version && locked === previous.locked));
    if (version) this.versions.set(account, {version, locked});
    if (publishing !== undefined && (locked || publishing !== version)) throw Error("cannot confirm current public visibility");
    return async (_post, writer) => writer === account;
  }
}
