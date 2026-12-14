import { check, fingerprint, signed, signingID } from "./proof.js";

const validName = (value: unknown): value is string =>
  typeof value === "string" && /^[a-z0-9_]{3,24}$/.test(value);

// The authority decides the first assignment. Keep that association for
// subsequent lookups on this client, even when posts come from a mirror.
export class Handles {
  private readonly pins = new Map<string, string>();

  async resolve(read: (path: string) => Promise<unknown>, origin: string, handle: string): Promise<string> {
    const name = handle.replace(/^@/, "");
    if (!validName(name)) throw Error("invalid account handle");
    const claims = await read("/names?prefix=" + name);
    check(Array.isArray(claims) && claims.length <= 10);
    const found = new Map<string, string>();
    for (const claim of claims) {
      check(typeof claim?.wire === "string" && claim.wire.length <= 1024);
      const fields: unknown = JSON.parse(claim.wire);
      check(Array.isArray(fields) && fields.length === 4);
      const [domain, authority, candidate, account] = fields;
      check(domain === "komorebi/name/v1" && authority === origin &&
        validName(candidate) && candidate.startsWith(name) && !found.has(candidate) &&
        fingerprint(account) && await signingID(claim.key) === account);
      signed(claim.key, claim.signature, new TextEncoder().encode(claim.wire));
      found.set(candidate, account);
    }
    const account = found.get(name);
    if (!account) throw Error("account handle not found");
    const previous = this.pins.get(name);
    if (previous && previous !== account) throw Error("account handle points to a different account");
    this.pins.set(name, account);
    return account;
  }
}
