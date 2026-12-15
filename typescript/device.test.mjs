import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { Client, generateSeed } from "./dist/index.js";

// Build wire records independently of the client's authorization code.
const digest = data => createHash("sha256").update(data).digest("hex");
const b64 = bytes => Buffer.from(bytes).toString("base64");
function signer(seed = generateSeed()) {
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  const key = b64(publicKey);
  const sign = wire => b64(ml_dsa65.sign(Buffer.from(wire), secretKey));
  return { key, id: digest(publicKey), sign, vote: wire => ({ key, signature: sign(wire) }) };
}

const seed = generateSeed(), root = signer(seed), admin = signer(), recovery = signer();
const first = signer(), extra = signer(), stranger = signer();
const account = root.id;
const authority = "https://authority.invalid", mirror = "https://mirror.invalid";
const reader = () => new Client(mirror, authority);

function post(writer, head, body) {
  const nonce = head.slice(0, 32) + digest(body).slice(0, 32);
  const wire = JSON.stringify(["komorebi/public-post/v2", account, 1, "Alice", body, nonce]);
  return { id: digest(wire), wire, ...writer.vote(wire) };
}
const original = post(root, account, "before migration");
const binding = "A".repeat(48), history = [original.id];
const setup = JSON.stringify(["komorebi/passkey/v1", account, [admin.id], [first.id],
  history, false, recovery.key, binding]);
const genesis = {
  root: root.key, signature: root.sign(setup), voters: [admin.key], writers: [first.key],
  receipts: [admin.vote(setup)], independent: true, recovery: recovery.key, binding, history
};
const start = {
  records: [genesis], head: digest(setup), generation: 0, version: 0, locked: false
};

function decide(prev, kind, value, archive = []) {
  const action = [kind, admin.key, value, archive], height = prev.records.length;
  const head = digest(JSON.stringify(["komorebi/decision/v1", account, prev.generation, height, prev.head, action]));
  const ballot = phase => [admin.vote(JSON.stringify(["komorebi/vote/v1", account, prev.generation,
    height, prev.head, head, 2, phase]))];
  const block = { action, round: 2, prevotes: ballot("prevote"), commits: ballot("commit") };
  if (kind === "device") block.receipts = ballot("receive");
  return {
    records: [...prev.records, block], head, generation: prev.generation + Number(kind === "device"),
    locked: kind === "visibility" ? value : prev.locked, version: prev.version + Number(kind === "visibility")
  };
}

const joined = decide(start, "device", ["", extra.key]);
const added = post(extra, joined.head, "from the new device");
const other = post(first, joined.head, "not in the signed archive");
const removed = decide(joined, "device", [extra.id, ""], [digest(added.id + extra.id)]);
const live = post(first, removed.head, "remaining device");

function relay(t, beforeTip) {
  let state, events;
  const writes = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    const { origin, pathname, searchParams } = new URL(url);
    if (options.body) {
      writes.push(url);
      throw Error("unexpected write");
    }
    if (pathname.startsWith("/relay/v1/posts")) {
      assert.equal(origin, mirror);
      if (pathname === "/relay/v1/posts") {
        assert.equal(searchParams.get("author"), account);
        return Response.json({ events, head: events[0].id, next: "", delta: false });
      }
      const event = events.find(e => pathname === "/relay/v1/posts/" + e.id);
      assert.ok(event);
      return Response.json(event);
    }
    assert.equal(origin, authority);
    if (pathname === "/relay/v1/owners/" + account) {
      if (searchParams.has("historyPage")) {
        assert.equal(searchParams.get("height"), "0");
        return Response.json(state.pages[Number(searchParams.get("historyPage"))]);
      }
      const record = state.records[Number(searchParams.get("height"))];
      return Response.json(record ? { record } : { pending: [] });
    }
    assert.equal(pathname, "/relay/v1/visibility/" + account);
    const tip = {head: state.head, locked: state.locked, version: state.version};
    if (beforeTip) await beforeTip();
    return Response.json(tip);
  });
  t.after(() => assert.deepEqual(writes, []));
  return (current, posts) => { state = current; events = posts; };
}

test("retired root posts require exact membership in the signed history page", async t => {
  const [early, omitted, late, outside] = ["a", "b", "c", "d"].map(body => post(root, account, body))
    .sort((a, b) => a.id < b.id ? -1 : 1);
  const filler = Array.from({length: 1023}, (_, i) => i.toString(16).padStart(64, "0"));
  const pages = [[...filler, early.id], [late.id]];
  const describe = chunks => chunks.map(ids => [ids.at(-1), digest(JSON.stringify(ids))]);
  const descriptors = describe(pages);
  const build = historyPages => {
    const wire = JSON.stringify(["komorebi/passkey/v2", account, [admin.id], [first.id],
      historyPages, false, recovery.key, binding]);
    const record = {...genesis, history: undefined, historyPages, signature: root.sign(wire), receipts: [admin.vote(wire)]};
    return {...start, records: [record], head: digest(wire), pages};
  };
  const set = relay(t), c = reader(), state = build(descriptors);
  const current = post(first, state.head, "after migration");
  const requests = () => fetch.mock.calls.map(({arguments: [url]}) => new URL(url).searchParams.get("historyPage"))
    .filter(index => index !== null);
  set(state, [early, omitted, current, late, outside]);
  assert.equal((await c.get(current.id)).id, current.id);
  assert.deepEqual(requests(), []);
  const result = await c.list({author: account});
  assert.deepEqual(result.posts.map(p => p.id), [early.id, current.id, late.id]);
  assert.equal(result.skipped, 2);
  await assert.rejects(c.get(outside.id));
  assert.deepEqual(requests(), ["0", "1"]);

  // A modified page still includes the requested ID, but its hash no longer matches.
  set({...state, pages: [pages[0], [omitted.id, late.id]]}, [late]);
  await assert.rejects(c.get(late.id));
  assert.deepEqual(requests(), ["0", "1", "1"]);
  await assert.rejects(c.list({author: account}));

  for (const invalid of [[descriptors[0]], descriptors.toReversed(), [descriptors[0], descriptors[0]]]) {
    set(build(invalid), [early]);
    await assert.rejects(reader().get(early.id));
  }
  set({...state, records: [{...state.records[0], history: [early.id]}]}, [early]);
  await assert.rejects(reader().get(early.id));
  // Even a correctly signed digest cannot waive page size, order or range checks.
  for (const [chunks, event] of [
    [[[early.id], pages[1]], early],
    [[[...filler.toReversed(), early.id], pages[1]], early],
    [[pages[0], [early.id, late.id]], late]
  ]) {
    set({...build(describe(chunks)), pages: chunks}, [event]);
    await assert.rejects(reader().get(event.id));
  }
});

async function check(c, events, expected) {
  const page = await c.list({ author: account });
  assert.deepEqual(page.posts.map(p => p.id), expected.map(e => e.id));
  assert.equal(page.skipped, events.length - expected.length);
  for (const event of events) {
    const i = expected.indexOf(event);
    if (i < 0) await assert.rejects(c.get(event.id));
    else {
      assert.equal(page.posts[i].author, account);
      assert.deepEqual(await c.get(event.id), page.posts[i]);
    }
  }
}

test("per-post authorization survives device changes without reviving a revoked signer", async t => {
  const set = relay(t), c = reader();
  const broken = { ...post(extra, joined.head, "altered"), signature: added.signature };
  const mixed = [original, post(stranger, joined.head, "unknown"), added, broken, other,
    post(root, joined.head, "retired root")];
  set(joined, mixed);
  await check(c, mixed, [original, added, other]);
  await assert.rejects(c.publish(seed, { name: "Alice", body: "blocked", visibilityVersion: 0 }));

  const later = [post(extra, joined.head, "replayed grant"), live, added,
    post(extra, removed.head, "revoked"), other];
  set(removed, later);
  await check(c, later, [live, added]);

  // An old log is internally consistent, but the reader has seen its successor.
  set(joined, [other]);
  await assert.rejects(c.get(other.id));
});

test("an archived proof binds both the post and its original writer", async t => {
  const swapped = { ...added, ...first.vote(added.wire) };
  const events = [swapped, live];
  relay(t)(removed, events);
  await check(reader(), events, [live]);
});

test("locking blocks new public posts but preserves previously sealed ones", async t => {
  const locked = decide(removed, "visibility", true, [digest(live.id + first.id)]);
  const events = [post(first, locked.head, "private epoch"), live, added];
  relay(t)(locked, events);
  await check(reader(), events, [live, added]);
});

test("a single-device account cannot be impersonated by a valid but unrelated key", async t => {
  const events = [added, original, other];
  relay(t)({ records: [], locked: false, version: 0 }, events);
  await check(reader(), events, [original]);
});

test("an unverifiable decision chain fails the page and individual lookup", async t => {
  const set = relay(t);
  for (const [name, corrupt] of Object.entries({
    "foreign root": s => Object.assign(s.records[0], { root: stranger.key, signature: stranger.sign(setup) }),
    "missing receipt": s => { delete s.records[1].receipts; },
    "wrong vote phase": s => { s.records[1].commits = s.records[1].prevotes; },
    "stale visibility": s => { s.head = start.head; },
    "truncated history": s => { s.head = removed.head; }
  })) {
    const state = structuredClone(joined);
    corrupt(state);
    set(state, [added]);
    const c = reader();
    await assert.rejects(c.list({ author: account }), name);
    await assert.rejects(c.get(added.id), name);
  }
});

test("a failed extension cannot replace the last verified history", async t => {
  const set = relay(t), c = reader();
  set(joined, [other, added]);
  assert.equal((await c.list({author: account})).posts.length, 2);
  const heights = () => fetch.mock.calls.map(({arguments: [url]}) => new URL(url).searchParams.get("height"))
    .filter(height => height !== null);
  assert.deepEqual(heights(), ["0", "1", "2"]);
  set({...removed, head: joined.head}, [live]);
  await assert.rejects(c.get(live.id));
  set(removed, [added, live]);
  assert.equal((await c.get(added.id)).id, added.id);
  assert.deepEqual(heights().slice(-3), ["0", "2", "3"]);
  set(joined, [added]);
  await assert.rejects(c.get(added.id));
});

test("parallel reads can confirm the same head but cannot undo a newer revocation", async t => {
  let pause;
  const set = relay(t, () => pause?.());
  for (const stale of [false, true]) {
    const c = reader();
    set(joined, [added]);
    await c.get(added.id);
    const reached = Promise.withResolvers(), resume = Promise.withResolvers();
    pause = () => {
      pause = undefined;
      reached.resolve();
      return resume.promise;
    };
    set(stale ? joined : removed, [added]);
    const delayed = c.get(added.id);
    await reached.promise;
    try {
      set(stale ? removed : joined, [added]);
      await c.get(added.id);
    } finally {
      resume.resolve();
    }
    if (stale) await assert.rejects(delayed);
    else assert.equal((await delayed).id, added.id);
    set(joined, [other]);
    await assert.rejects(c.get(other.id));
  }
});
