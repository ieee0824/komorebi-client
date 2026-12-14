import { Authority, relayURL } from "./authority.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const domain = "komorebi/public-post/v2";
const utf8 = new TextEncoder();
const hex = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
const hash = async (data: Uint8Array<ArrayBuffer>) => hex(new Uint8Array(await crypto.subtle.digest("SHA-256", data)));
const b64 = (data: Uint8Array) => btoa(String.fromCharCode(...data));
const id = (x: unknown): x is string => typeof x === "string" && /^[a-f0-9]{64}$/.test(x);
const text = (x: unknown, max: number, optional = false): x is string =>
  typeof x === "string" && (optional || !!x.trim()) && [...x].length <= max && !/[\ud800-\udfff]/u.test(x);

export interface Query {
  author?: string;
  replyTo?: string;
  search?: string;
  before?: string;
  since?: string;
}
export interface Draft {
  name: string;
  body: string;
  replyTo?: string;
  visibilityVersion: number;
}
export interface Post {
  id: string;
  author: string;
  created: number;
  name: string;
  body: string;
  replyTo?: string;
  repostOf?: string;
  repostAuthor?: string;
  mediaID?: string;
}
export interface Page {
  posts: Post[];
  next: string;
  head: string;
  delta: boolean;
  skipped: number;
}
export class HTTPError extends Error {
  constructor(readonly status: number) { super("relay HTTP " + status); }
}
export function generateSeed(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32));
}

async function verify(event: unknown): Promise<Post> {
  if (!event || typeof event !== "object") throw Error("invalid event");
  const e = event as Record<string, unknown>;
  if (!id(e.id) || typeof e.wire !== "string" || e.wire.length > 12000 ||
      typeof e.key !== "string" || e.key.length !== 2604 ||
      typeof e.signature !== "string" || e.signature.length !== 4412) throw Error("invalid envelope");
  const raw = utf8.encode(e.wire);
  const fields: unknown = JSON.parse(e.wire);
  if (!Array.isArray(fields) || fields.length < 6 || fields.length > 9 ||
      raw.length > 12000 || JSON.stringify(fields) !== e.wire || await hash(raw) !== e.id)
    throw Error("invalid wire");
  const [type, author, created, name, body, nonce, target, owner, media] = fields;
  if (type !== domain || !id(author) || !id(nonce) || !Number.isSafeInteger(created) ||
      created <= 0 || created > Date.now()+60000 || !text(name, 80) || !text(body, 180, fields.length >= 8) ||
      (fields.length > 6 && !id(target) && !(fields.length === 9 && target === null)) ||
      (fields.length === 8 && !id(owner)) || (fields.length === 9 && (owner !== null || !id(media))))
    throw Error("invalid post");
  const key = Uint8Array.from(atob(e.key), c => c.charCodeAt(0));
  const sig = Uint8Array.from(atob(e.signature), c => c.charCodeAt(0));
  if (b64(key) !== e.key || b64(sig) !== e.signature || await hash(key) !== author ||
      !ml_dsa65.verify(sig, raw, key)) throw Error("unverified post");
  const post: Post = { id: e.id, author, created, name, body };
  if (fields.length === 8) return {...post, repostOf: target, repostAuthor: owner};
  return {...post, replyTo: target ?? undefined, mediaID: media};
}

export class Client {
  private readonly base: string;
  private readonly trusted: string;
  private readonly authority = new Authority();
  constructor(origin: string, authority = origin) {
    this.base = relayURL(origin) + "/posts";
    this.trusted = relayURL(authority);
  }

  private permission(account: string, key: string, publishing?: number) {
    return this.authority.permission(path => this.request(this.trusted + path),account,key,publishing);
  }

  private async request(url: string, payload?: unknown) {
    const res = await fetch(url, {
      credentials: "omit", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(15000),
      ...(payload ? {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload)} : {})
    });
    if (!res.ok) {
      await res.body?.cancel();
      throw new HTTPError(res.status);
    }
    if (!res.body) throw Error("missing response");
    const reader = res.body.getReader();
    const decoder = new TextDecoder("utf-8", {fatal: true});
    let size = 0, data = "";
    try {
      while (true) {
        const {done, value} = await reader.read();
        if (done) break;
        size += value.length;
        if (size > 1048576) throw Error("relay response too large");
        data += decoder.decode(value, {stream:true});
      }
      return JSON.parse(data + decoder.decode());
    } finally { await reader.cancel(); }
  }

  async list(q: Query = {}): Promise<Page> {
    if (q.before && q.since) throw Error("before and since are exclusive");
    const params = new URLSearchParams();
    for (const key of ["author","replyTo","search","before","since"] as const) {
      const v = q[key];
      if (v) params.set(key, v);
    }
    const {events, next, head, delta} = await this.request(this.base+"?" + params);
    if (!Array.isArray(events) || events.length > 20 || typeof next !== "string" ||
        (head !== "empty" && !id(head)) || typeof delta !== "boolean") throw Error("invalid relay page");
    const posts: Post[] = [];
    const checked = new Map<string, Set<string> | null>();
    for (const e of events) {
      const p = await verify(e).catch(() => null);
      if (!p || (q.author && p.author !== q.author) || (q.replyTo && p.replyTo !== q.replyTo)) continue;
      if (!checked.has(p.author)) checked.set(p.author,await this.permission(p.author,e.key));
      const history = checked.get(p.author);
      if (history === null || history?.has(p.id)) posts.push(p);
    }
    return {posts, next, head, delta, skipped: events.length - posts.length};
  }

  async get(postID: string): Promise<Post> {
    if (!id(postID)) throw Error("invalid post ID");
    const event = await this.request(this.base + "/" + postID);
    const p = await verify(event);
    if (p.id !== postID) throw Error("post ID mismatch");
    const history = await this.permission(p.author,event.key);
    if (history && !history.has(postID)) throw Error("post not authorized");
    return p;
  }

  async publish(seed: Uint8Array, draft: Draft): Promise<Post> {
    const {name, body, replyTo, visibilityVersion} = draft;
    if (seed.length !== 32 || !text(name,80) || !text(body,180) || (replyTo && !id(replyTo)) ||
        !Number.isSafeInteger(visibilityVersion) || visibilityVersion < 0) throw Error("invalid draft or seed");
    const {publicKey, secretKey} = ml_dsa65.keygen(seed);
    const account = await hash(publicKey);
    await this.permission(account,b64(publicKey),visibilityVersion);
    const fields = [domain, account, Date.now(), name, body, hex(generateSeed())];
    if (replyTo) fields.push(replyTo);
    const wire = JSON.stringify(fields);
    const raw = utf8.encode(wire);
    const event = {id: await hash(raw), key: b64(publicKey), wire, signature: b64(ml_dsa65.sign(raw, secretKey))};
    const ack = await this.request(this.trusted + "/posts", {...event, visibilityVersion});
    if (ack.id !== event.id) throw Error("relay acknowledgement mismatch");
    return verify(event);
  }
}
