import { Authority, relayURL, type Permission } from "./authority.js";
import { Handles } from "./handle.js";
import { maxPostWireBytes, validPostBody, validStoredPostBody } from "./post-text.js";
import { b64, digest as hash, fingerprint as id, hex, signed, signingID, utf8 } from "./proof.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const domain = "komorebi/public-post/v2";
const validName = (x: unknown): x is string =>
  typeof x === "string" && !!x.trim() && [...x].length <= 80 && !/[\ud800-\udfff]/u.test(x);

export interface Query {
  /** Account ID or exact local @handle. */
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

// A signature identifies the signing key. Its right to speak for the author
// must still be verified before exposing this post to callers.
async function verify(event: unknown) {
  if (!event || typeof event !== "object") throw Error("invalid event");
  const e = event as Record<string, unknown>;
  if (!id(e.id) || typeof e.wire !== "string" || e.wire.length > maxPostWireBytes ||
      typeof e.key !== "string" || e.key.length !== 2604 ||
      typeof e.signature !== "string" || e.signature.length !== 4412) throw Error("invalid envelope");
  const raw = utf8.encode(e.wire);
  const fields: unknown = JSON.parse(e.wire);
  if (!Array.isArray(fields) || fields.length < 6 || fields.length > 9 ||
      raw.length > maxPostWireBytes || JSON.stringify(fields) !== e.wire || await hash(raw) !== e.id)
    throw Error("invalid wire");
  const [type, author, created, name, body, nonce, target, owner, media] = fields;
  if (type !== domain || !id(author) || !id(nonce) || !Number.isSafeInteger(created) ||
      created <= 0 || created > Date.now()+60000 || !validName(name) ||
      !validStoredPostBody(body) || (fields.length < 8 && !body.trim()) ||
      (fields.length > 6 && !id(target) && !(fields.length === 9 && target === null)) ||
      (fields.length === 8 && !id(owner)) || (fields.length === 9 && (owner !== null || !id(media))))
    throw Error("invalid post");
  signed(e.key, e.signature, raw);
  const writer = await signingID(e.key);
  const post: Post = {id: e.id, author, created, name, body};
  if (fields.length === 8) Object.assign(post, {repostOf: target, repostAuthor: owner});
  else Object.assign(post, {replyTo: target ?? undefined, mediaID: media});
  return {post, writer, nonce, textOnly: fields.length <= 7};
}

export class Client {
  private readonly base: string;
  private readonly trusted: string;
  private readonly handles = new Handles();
  private readonly authority: Authority;
  constructor(origin: string, authority = origin) {
    this.base = relayURL(origin) + "/posts";
    this.trusted = relayURL(authority);
    this.authority = new Authority((path, signal) => this.request(this.trusted + path, undefined, signal));
  }

  /** Resolve an exact account name at the trusted authority, even when reading from a mirror. */
  async resolveHandle(handle: string): Promise<string> {
    return this.handles.resolve(path => this.request(this.trusted + path), new URL(this.trusted).origin, handle);
  }

  private async request(url: string, payload?: unknown, deadline?: AbortSignal) {
    const timeout = AbortSignal.timeout(15000);
    const res = await fetch(url, {
      credentials: "omit", redirect: "error", cache: "no-store",
      signal: deadline ? AbortSignal.any([deadline, timeout]) : timeout,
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
    if (q.author?.startsWith("@")) q = {...q, author: await this.resolveHandle(q.author)};
    const params = new URLSearchParams();
    for (const key of ["author","replyTo","search","before","since"] as const) {
      const v = q[key];
      if (v) params.set(key, v);
    }
    const {events, next, head, delta} = await this.request(this.base+"?" + params);
    if (!Array.isArray(events) || events.length > 20 || typeof next !== "string" ||
        (head !== "empty" && !id(head)) || typeof delta !== "boolean") throw Error("invalid relay page");
    const posts: Post[] = [];
    const checked = new Map<string, Permission>();
    for (const event of events) {
      const verified = await verify(event).catch(() => null);
      if (!verified) continue;
      const {post, writer, nonce, textOnly} = verified;
      if ((q.author && post.author !== q.author) || (q.replyTo && post.replyTo !== q.replyTo)) continue;
      let allowed = checked.get(post.author);
      if (!allowed) {
        allowed = await this.authority.permission(post.author);
        checked.set(post.author, allowed);
      }
      if (await allowed(post.id, writer, nonce, textOnly)) posts.push(post);
    }
    return {posts, next, head, delta, skipped: events.length - posts.length};
  }

  async get(postID: string): Promise<Post> {
    if (!id(postID)) throw Error("invalid post ID");
    const event = await this.request(this.base + "/" + postID);
    const {post, writer, nonce, textOnly} = await verify(event);
    if (post.id !== postID) throw Error("post ID mismatch");
    const allowed = await this.authority.permission(post.author);
    if (!await allowed(postID, writer, nonce, textOnly)) throw Error("post not authorized");
    return post;
  }

  async publish(seed: Uint8Array, draft: Draft): Promise<Post> {
    const {name, body, replyTo, visibilityVersion} = draft;
    if (seed.length !== 32 || !validName(name) || !validPostBody(body) || !body.trim() || (replyTo && !id(replyTo)) ||
        !Number.isSafeInteger(visibilityVersion) || visibilityVersion < 0) throw Error("invalid draft or seed");
    const {publicKey, secretKey} = ml_dsa65.keygen(seed);
    const account = await hash(publicKey);
    await this.authority.permission(account, visibilityVersion);
    const fields = [domain, account, Date.now(), name, body, hex(generateSeed())];
    if (replyTo) fields.push(replyTo);
    const wire = JSON.stringify(fields);
    const raw = utf8.encode(wire);
    const event = {id: await hash(raw), key: b64(publicKey), wire, signature: b64(ml_dsa65.sign(raw, secretKey))};
    const ack = await this.request(this.trusted + "/posts", {...event, visibilityVersion});
    if (ack.id !== event.id) throw Error("relay acknowledgement mismatch");
    const {post, writer} = await verify(event);
    if (writer !== account || post.author !== account) throw Error("unexpected signer");
    return post;
  }
}
