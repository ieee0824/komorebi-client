import { check, decode, digest, encode, fingerprint, record, signed, signingID } from "./proof.js";

interface Admin { key: string; kem?: string }

export interface OwnerState {
  account: string;
  head: string;
  height: number;
  generation: number;
  independent: boolean;
  locked: boolean;
  version: number;
  voters: string[];
  admins: Admin[];
  recovery?: string;
  writers: string[];
  paired: string[];
  bots: string[];
  revoked: Set<string>;
  archiveHead?: string;
}

const binding = (v: unknown) => typeof v === "string" && /^[A-Za-z0-9+/=]{40,5000}$/.test(v);
const ordered = (v: unknown): v is string[] => Array.isArray(v) && v.length <= 1024 &&
  v.every((id, i) => fingerprint(id) && (!i || id > v[i - 1]));
const isAdmin = (s: OwnerState, key: string) => s.admins.some(a => a.key === key);

type HistoryPages = [lastID: string, hash: string][];
const validPages = (v: unknown): v is HistoryPages => Array.isArray(v) && v.length >= 2 && v.length <= 720 &&
  v.every((pair, i) => Array.isArray(pair) && pair.length === 2 && fingerprint(pair[0]) &&
    fingerprint(pair[1]) && (!i || pair[0] > v[i - 1][0]));

export async function verifiedHistoryPage(pages: HistoryPages, index: number, ids: unknown) {
  const [last, hash] = pages[index];
  check(ordered(ids) && ids.length && (index === pages.length - 1 || ids.length === 1024) &&
    (!index || ids[0] > pages[index - 1][0]) && ids.at(-1) === last && await digest(encode(ids)) === hash);
  return new Set(ids);
}

function quorum(keys: string[], data: Uint8Array, votes: unknown, need = Math.min(3, keys.length)) {
  check(Array.isArray(votes) && votes.length >= need && votes.length <= keys.length);
  const remaining = new Set(keys);
  for (const vote of votes) {
    record(vote);
    check(typeof vote.key === "string" && remaining.delete(vote.key));
    signed(vote.key, vote.signature, data);
  }
}

// Genesis is signed by the account root and acknowledged by every voter.
// Neither the root nor the account ID can be inferred from a device signature.
export async function initialState(account: string, genesis: unknown) {
  record(genesis);
  const {root, voters, writers, independent = false, locked = false, history, historyPages, recovery} = genesis;
  check(await signingID(root) === account && Array.isArray(voters));
  const n = voters.length;
  check(n >= 1 && n <= 4 && typeof independent === "boolean" && typeof locked === "boolean");
  check(independent ? writers !== undefined : n === 4 && !locked);
  check(history === undefined || (ordered(history) && history.length > 0));
  check(historyPages === undefined || (n === 1 && independent && history === undefined && validPages(historyPages)));
  const seen = new Set([root]);
  const uniqueID = (key: unknown) => {
    check(!seen.has(key));
    seen.add(key);
    return signingID(key);
  };
  const ids = await Promise.all(voters.map(uniqueID));
  let fields: unknown[] = history
    ? ["komorebi/owners/v2", account, ids, history]
    : ["komorebi/owners/v1", account, ids];
  let paired: string[] = [];
  if (writers !== undefined) {
    check(Array.isArray(writers) && writers.length === n);
    paired = await Promise.all(writers.map(uniqueID));
    fields = [independent ? "komorebi/owners/v4" : "komorebi/owners/v3", account, ids, paired, historyPages ?? history ?? null];
    if (independent) fields.push(locked);
  }
  if (n === 1) {
    check(typeof recovery === "string" && binding(genesis.binding));
    await uniqueID(recovery);
    fields[0] = historyPages ? "komorebi/passkey/v2" : "komorebi/passkey/v1";
    fields.push(recovery, genesis.binding);
  } else check(recovery === undefined && genesis.binding === undefined);
  const data = encode(fields);
  signed(root, genesis.signature, data);
  quorum(voters, data, genesis.receipts, n);
  const state: OwnerState = {
    account, head: await digest(data), height: 0, generation: 0, independent, locked, version: 0,
    voters, admins: n === 1 ? [{key: voters[0]}] : [], recovery, paired, writers: paired.slice(),
    revoked: new Set(), bots: []
  };
  return {state, history: new Set(history ?? []), historyPages};
}

async function freshKey(s: OwnerState, key: unknown) {
  const id = await signingID(key);
  check(id !== s.account && !s.revoked.has(id) && !s.writers.includes(id) && !s.bots.includes(id));
  check(typeof key === "string" && !s.voters.includes(key) && !isAdmin(s, key) && key !== s.recovery);
  return id;
}

function remove(ids: string[], id: string, revoked: Set<string>) {
  const index = ids.indexOf(id);
  check(index >= 0);
  ids.splice(index, 1);
  revoked.add(id);
}

async function changeAdmin(s: OwnerState, signer: string, add: boolean, value: unknown) {
  check(isAdmin(s, signer) && Array.isArray(value) && typeof value[0] === "string");
  const [key, second, third, first] = value;
  if (add) {
    check(value.length === 4 && s.admins.length < 8 && binding(second));
    await freshKey(s, key);
    decode(third, 1184);
    decode(first, 1184);
    check(!s.admins[0].kem || s.admins[0].kem === first);
    s.admins[0].kem = first;
    check(!s.admins.some(a => a.kem === third));
    s.admins.push({key, kem: third});
  } else {
    check(value.length <= 3 && s.admins.length > 1 && key !== signer && isAdmin(s, key));
    s.admins = s.admins.filter(a => a.key !== key);
    s.revoked.add(await signingID(key));
    if (value.length >= 2) {
      check(Array.isArray(second) && second.length < s.writers.length && (second.length || value.length === 3));
      for (const id of second) remove(s.writers, id, s.revoked);
      if (second.length) {
        s.paired = s.writers.slice();
        s.generation++;
      }
    }
    if (value.length === 3) {
      check(Array.isArray(third) && third.length && third.length <= s.bots.length);
      for (const id of third) remove(s.bots, id, s.revoked);
    }
  }
  s.voters = [s.admins[0].key];
}

// Passkey decisions have one signer. Recovery rotates the whole roster and
// invalidates prior devices and bots. Bot keys are never device writers.
async function passkeyChange(s: OwnerState, kind: string, key: string, value: unknown) {
  switch (kind) {
    case "device": {
      check(isAdmin(s, key) && Array.isArray(value) && value.length === 2);
      const [old, fresh] = value;
      check(typeof old === "string" && typeof fresh === "string" && (old || fresh));
      if (old) remove(s.writers, old, s.revoked);
      if (fresh) s.writers.push(await freshKey(s, fresh));
      check(s.writers.length >= 1 && s.writers.length <= 4);
      s.paired = s.writers.slice();
      s.generation++;
      break;
    }
    case "add-key":
    case "remove-key":
      await changeAdmin(s, key, kind === "add-key", value);
      break;
    case "rotate": {
      check(key === s.recovery && Array.isArray(value) && value.length === 4 && binding(value[3]));
      const ids = await Promise.all(value.slice(0, 3).map(k => freshKey(s, k)));
      check(new Set(ids).size === 3);
      for (const id of [...s.bots, ...s.writers]) s.revoked.add(id);
      for (const k of [key, ...s.admins.map(a => a.key)]) s.revoked.add(await signingID(k));
      s.bots = [];
      s.admins = [{key: value[0]}];
      s.voters = [value[0]];
      s.recovery = value[1];
      s.writers = [ids[2]];
      s.paired = s.writers.slice();
      s.generation++;
      break;
    }
    case "bot": {
      check(isAdmin(s, key) && Array.isArray(value) && value.length === 2);
      const [bot, grant] = value;
      check(fingerprint(bot) && bot !== s.account && !s.writers.includes(bot) && !s.revoked.has(bot));
      check(grant === !s.bots.includes(bot) && (!grant || s.bots.length < 4));
      for (const k of [s.recovery, ...s.admins.map(a => a.key)]) check(bot !== await signingID(k));
      if (grant) s.bots.push(bot);
      else remove(s.bots, bot, s.revoked);
      break;
    }
    default: throw Error("unsupported owner decision");
  }
}

async function replaceVoter(s: OwnerState, key: string, value: unknown, expand: boolean) {
  const slot = s.voters.indexOf(key);
  check(slot >= 0 && (!expand || (s.independent && s.voters.length < 4)));
  let voter = value;
  if (s.paired.length) {
    check(Array.isArray(value) && value.length === 2 && s.paired.length === s.voters.length);
    voter = value[0];
    const writer = await freshKey(s, value[1]);
    if (expand) s.paired.push(writer);
    else {
      const old = s.paired[slot];
      s.revoked.add(old);
      s.writers = s.writers.filter(id => id !== old);
      s.paired[slot] = writer;
    }
    s.writers.push(writer);
  }
  check(typeof voter === "string");
  await freshKey(s, voter);
  if (expand) s.voters.push(voter);
  else {
    s.voters[slot] = voter;
    s.revoked.add(await signingID(key));
  }
  s.generation++;
}

// Apply a change to a private copy. No permissions or archives are published
// until both voting phases and any new roster's receipts are verified.
export async function advance(previous: OwnerState, block: unknown) {
  record(block);
  const {action, round, receipts = []} = block;
  check(Array.isArray(action) && typeof round === "number" && Number.isSafeInteger(round) && round >= 0);
  const [kind, key, value, proofs] = action;
  check(typeof kind === "string" && typeof key === "string");
  const id = await signingID(key);
  check(id !== previous.account && !previous.revoked.has(id));
  const passkey = previous.admins.length > 0;
  const priorHead = previous.archiveHead ?? previous.head;
  if (previous.independent) {
    const kinds = passkey ? ["visibility", "device", "rotate", "add-key", "remove-key", "bot", "checkpoint"] :
      ["visibility", "replace", "expand", "passkey"];
    check(kinds.includes(kind) && action.length === 4 && ordered(proofs));
  } else {
    check(action.length === (["independent", "approve", "revoke"].includes(kind) ? 2 : 3));
  }

  const s = structuredClone(previous);
  delete s.archiveHead;
  let permits: string[] = [];
  switch (kind) {
    case "checkpoint":
      check(passkey && (isAdmin(s, key) || key === s.recovery) && value === priorHead && proofs.length === 1024);
      s.archiveHead = priorHead;
      break;
    case "passkey": {
      check(s.independent && !passkey && s.voters.includes(key) && s.paired.length === s.voters.length);
      check(Array.isArray(value) && value.length === 3 && value[0] !== value[1] && binding(value[2]));
      await freshKey(s, value[0]);
      await freshKey(s, value[1]);
      for (const voter of s.voters) s.revoked.add(await signingID(voter));
      s.voters = [value[0]];
      s.admins = [{key: value[0]}];
      s.recovery = value[1];
      s.generation++;
      break;
    }
    case "visibility":
      check((s.voters.includes(key) || isAdmin(s, key)) && typeof value === "boolean" && value !== s.locked);
      s.locked = value;
      s.version++;
      break;
    case "independent":
      check(s.voters.includes(key) && s.paired.length === s.voters.length);
      s.independent = true;
      break;
    case "approve":
      check(!s.voters.includes(key) && !s.writers.includes(id));
      s.writers.push(id);
      break;
    case "revoke":
      remove(s.writers, id, s.revoked);
      break;
    case "permit":
      check(!s.locked && s.writers.includes(id) && Array.isArray(value) && value.length > 0 &&
        value.length <= 32 && value.every(fingerprint) && new Set(value).size === value.length);
      permits = value;
      break;
    case "replace":
    case "expand":
      await replaceVoter(s, key, value, kind === "expand");
      break;
    default:
      check(passkey);
      await passkeyChange(s, kind, key, value);
  }

  s.height++;
  s.head = await digest(encode(["komorebi/decision/v1", s.account, previous.generation, s.height, previous.head, action]));
  const ballot = (phase: string) => encode(["komorebi/vote/v1", s.account, previous.generation,
    s.height, previous.head, s.head, round, phase]);
  const signers = passkey ? [key] : previous.voters;
  quorum(signers, ballot("prevote"), block.prevotes);
  quorum(signers, ballot("commit"), block.commits);
  if (s.generation !== previous.generation || kind === "add-key") {
    const receivers = kind === "add-key" ? [value[0]] :
      kind === "device" || kind === "remove-key" ? [key] : s.voters;
    quorum(receivers, ballot("receive"), receipts);
  } else check(Array.isArray(receipts) && !receipts.length);
  return {state: s, permits, writer: id, archive: (proofs ?? []) as string[], checkpoint: kind === "checkpoint"};
}
