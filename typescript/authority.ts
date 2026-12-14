import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const encode = (fields: unknown[]) => new TextEncoder().encode(JSON.stringify(fields));
const fingerprint = /^[a-f0-9]{64}$/;
function check(value: unknown): asserts value {
  if (!value) throw Error("cannot confirm posting permission");
}
function decode(value: string, size: number) {
  check(typeof value === "string" && value.length === size);
  const bytes = Uint8Array.from(atob(value), c => c.charCodeAt(0));
  check(btoa(String.fromCharCode(...bytes)) === value);
  return bytes;
}
function signed(key: string, signature: string, data: Uint8Array) {
  check(ml_dsa65.verify(decode(signature,4412), data, decode(key,2604)));
}
async function digest(data: Uint8Array<ArrayBuffer>) {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  return Array.from(bytes, b => b.toString(16).padStart(2,"0")).join("");
}

interface Genesis {
  root: string;
  voters: string[];
  writers?: string[];
  independent?: boolean;
  locked?: boolean;
  history?: string[];
  signature: string;
  receipts: {key: string; signature: string}[];
  recovery?: string;
  binding?: string;
}

// Retired root keys can only sign the exact posts listed at migration.
async function verifyGenesis(g: Genesis, account: string, key: string) {
  const {root, voters, writers, independent=false, locked=false, history, recovery, binding} = g;
  check(root === key && Array.isArray(voters) && Array.isArray(g.receipts));
  const n = voters.length;
  check(n >= 1 && n <= 4 && g.receipts.length === n);
  check(typeof independent === "boolean" && typeof locked === "boolean");
  check(independent ? !!writers : n === 4 && !locked);
  const seen = new Set([key]);
  const keyID = (k: string) => {
    check(!seen.has(k));
    seen.add(k);
    const raw = decode(k,2604);
    check(raw.length === 1952);
    return digest(raw);
  };
  const ids = await Promise.all(voters.map(keyID));
  let fields: unknown[] = ["komorebi/owners/v1",account,ids];
  if (history !== undefined) {
    check(Array.isArray(history) && history.length > 0 && history.length <= 1024);
    check(history.every((id,i) => typeof id === "string" && fingerprint.test(id) && (!i || id > history[i-1])));
    fields = ["komorebi/owners/v2",account,ids,history];
  }
  if (writers !== undefined) {
    check(Array.isArray(writers) && writers.length === n);
    fields = [independent ? "komorebi/owners/v4" : "komorebi/owners/v3",account,ids,
      await Promise.all(writers.map(keyID)),history ?? null];
    if (independent) fields.push(locked);
  }
  if (n === 1) {
    check(recovery && typeof binding === "string" && /^[A-Za-z0-9+/=]{40,5000}$/.test(binding));
    await keyID(recovery);
    fields[0] = "komorebi/passkey/v1";
    fields.push(recovery,binding);
  } else check(!recovery && !binding);
  const raw = encode(fields);
  signed(root,g.signature,raw);
  const remaining = new Set(voters);
  for (const vote of g.receipts) {
    check(remaining.delete(vote.key));
    signed(vote.key,vote.signature,raw);
  }
  return digest(raw);
}

export function relayURL(origin: string) {
  const u = new URL(origin);
  const local = u.hostname === "localhost" || u.hostname === "[::1]" || /^127(?:\.[0-9]+){3}$/.test(u.hostname);
  if (u.href !== u.origin + "/" || !(u.protocol === "https:" || u.protocol === "http:" && local))
    throw Error("expected HTTPS origin or local HTTP");
  return u.origin + "/relay/v1";
}

export class Authority {
  private readonly retired = new Map<string,string>();
  private readonly versions = new Map<string,{version:number; locked:boolean}>();

  async permission(read: (path:string)=>Promise<any>, account:string, key:string, publishing?:number) {
    const owners = await read("/owners/" + account + "?height=0");
    if (owners.record !== undefined) {
      const proof = await verifyGenesis(owners.record,account,key);
      const pinned = this.retired.get(account);
      check(!pinned || pinned === proof);
      this.retired.set(account,proof);
      check(publishing === undefined);
      return new Set<string>(owners.record.history ?? []);
    }
    check(Array.isArray(owners.pending) && !owners.pending.length && owners.setup === undefined);
    const {version,locked,head,record} = await read("/visibility/" + account);
    check(head === undefined && typeof locked === "boolean" && Number.isSafeInteger(version) && version >= 0);
    if (version === 0) check(!locked && record === undefined);
    else {
      const fields = ["komorebi/visibility/v1",account,version,locked];
      check(record?.key === key && record.wire === JSON.stringify(fields));
      signed(key,record.signature,encode(fields));
    }
    check(!this.retired.has(account));
    const previous = this.versions.get(account);
    check(!previous || version > previous.version || (version === previous.version && locked === previous.locked));
    if (version) this.versions.set(account,{version,locked});
    if (publishing !== undefined && (locked || publishing !== version)) throw Error("cannot confirm current public visibility");
    return null;
  }
}
