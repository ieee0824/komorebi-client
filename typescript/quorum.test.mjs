import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { Client } from "./dist/index.js";

const origin = "https://example.invalid";
const hash = value => createHash("sha256").update(value).digest("hex");
const key = () => {
  const { publicKey, secretKey } = ml_dsa65.keygen();
  return {
    key: Buffer.from(publicKey).toString("base64"),
    id: hash(publicKey),
    sign: wire => Buffer.from(ml_dsa65.sign(Buffer.from(wire), secretKey)).toString("base64"),
  };
};
const vote = (k, wire) => ({ key: k.key, signature: k.sign(wire) });

// Create and sign the wire records independently of the client's verifier.
function relay(t, root, voters, fields, extra = {}) {
  const account = root.id;
  const wire = JSON.stringify(fields);
  let head = hash(wire), locked = false, version = 0;
  const records = [{
    root: root.key, signature: root.sign(wire), voters: voters.map(v => v.key),
    receipts: voters.map(v => vote(v, wire)), ...extra,
  }];
  const events = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(options.method ?? "GET", "GET");
    const u = new URL(url);
    assert.equal(u.origin, origin);
    const path = u.pathname;
    if (path === "/relay/v1/owners/" + account) {
      const record = records[u.searchParams.get("height")];
      return Response.json(record ? { record } : { pending: [] });
    }
    if (path === "/relay/v1/visibility/" + account) {
      assert.equal(u.search, "");
      return Response.json({ head, locked, version });
    }
    if (path === "/relay/v1/posts")
      return Response.json({ events, head: events[0].id, next: "", delta: false });
    const event = events.find(e => path === "/relay/v1/posts/" + e.id);
    assert.ok(event, "unexpected request " + path);
    return Response.json(event);
  });
  return {
    get head() { return head; },
    post(writer, body, epoch = head, suffix = []) {
      const nonce = epoch.slice(0, 32) + hash(body).slice(0, 32);
      const wire = JSON.stringify(["komorebi/public-post/v2", account, 1, "Alice", body, nonce, ...suffix]);
      const id = hash(wire);
      events.push({ id, wire, ...vote(writer, wire) });
      return id;
    },
    // The fixtures below only advance the generation in their last decision.
    decide(action, signers, receivers = []) {
      const previous = head, height = records.length;
      head = hash(JSON.stringify(["komorebi/decision/v1", account, 0, height, previous, action]));
      const votes = (keys, phase) => keys.map(k => vote(k, JSON.stringify([
        "komorebi/vote/v1", account, 0, height, previous, head, 0, phase,
      ])));
      const block = {
        action, round: 0, prevotes: votes(signers, "prevote"), commits: votes(signers, "commit"),
        receipts: votes(receivers, "receive"),
      };
      records.push(block);
      if (action[0] === "visibility") {
        locked = action[2];
        version++;
      }
      return block;
    },
  };
}

test("a quorum permit survives revocation for the exact granted post only", async t => {
  const root = key(), writer = key(), voters = Array.from({ length: 4 }, key);
  const feed = relay(t, root, voters, ["komorebi/owners/v1", root.id, voters.map(v => v.id)]);
  const approved = feed.post(writer, "permitted");
  const denied = feed.post(writer, "not granted");
  const quorum = voters.slice(0, 3);
  feed.decide(["approve", writer.key], quorum);
  const permit = feed.decide(["permit", writer.key, [approved]], quorum);
  feed.decide(["revoke", writer.key], quorum);

  const client = new Client(origin);
  const page = await client.list({ author: root.id });
  assert.deepEqual(page.posts.map(p => p.id), [approved]);
  assert.equal(page.skipped, 1);
  assert.deepEqual(await client.get(approved), page.posts[0]);
  await assert.rejects(client.get(denied));

  // Start fresh each time so a previously verified log cannot mask a bad vote.
  const [a, b] = permit.commits;
  for (const commits of [[a, b], [a, b, b]]) {
    permit.commits = commits;
    await assert.rejects(new Client(origin).list({ author: root.id }));
    await assert.rejects(new Client(origin).get(approved));
  }
});

test("a checkpoint preserves the signing epoch until recovery rotates the keys", async t => {
  const root = key(), admin = key(), backup = key(), writer = key();
  const binding = "A".repeat(48);
  const feed = relay(t, root, [admin], [
    "komorebi/passkey/v1", root.id, [admin.id], [writer.id], null, false, backup.key, binding,
  ], { independent: true, writers: [writer.key], recovery: backup.key, binding });

  const epoch = feed.head;
  const archived = feed.post(writer, "archived");
  const proofs = Array.from({ length: 1023 }, (_, i) => hash(String(i)));
  proofs.push(hash(archived + writer.id));
  feed.decide(["checkpoint", admin.key, epoch, proofs.sort()], [admin]);
  const unsealed = feed.post(writer, "same epoch", epoch);
  const client = new Client(origin);
  assert.deepEqual((await client.list()).posts.map(p => p.id), [archived, unsealed]);

  const next = key(), fresh = key();
  const rotation = feed.decide([
    "rotate", backup.key, [next.key, key().key, fresh.key, binding], [],
  ], [backup], [next]);
  const current = feed.post(fresh, "new device");
  const revoked = feed.post(writer, "old device after recovery");
  const page = await client.list();
  assert.deepEqual(page.posts.map(p => p.id), [archived, current]);
  assert.equal(page.skipped, 2);
  await assert.rejects(client.get(revoked));
  await assert.rejects(client.get(unsealed));

  rotation.receipts = [];
  await assert.rejects(new Client(origin).get(current));
});

test("a second passkey can authorize both devices and text-only bots", async t => {
  const root = key(), admin = key(), second = key(), backup = key(), first = key(), extra = key(), bot = key();
  const binding = "B".repeat(48);
  const feed = relay(t, root, [admin], [
    "komorebi/passkey/v1", root.id, [admin.id], [first.id], null, false, backup.key, binding,
  ], { independent: true, writers: [first.key], recovery: backup.key, binding });
  const kem = n => Buffer.alloc(1184, n).toString("base64");
  const add = feed.decide(["add-key", admin.key, [second.key, binding, kem(2), kem(1)], []], [admin], [second]);
  feed.decide(["bot", second.key, [bot.id, true], []], [second]);
  feed.decide(["device", second.key, ["", extra.key], []], [second], [second]);
  const post = feed.post(extra, "from new device", feed.head, [null, null, hash("photo")]);
  const botPost = feed.post(bot, "announcement");
  const client = new Client(origin);
  const page = await client.list();
  assert.deepEqual(page.posts.map(p => p.id), [post, botPost]);
  assert.equal(page.skipped, 0);
  assert.deepEqual(await client.get(botPost), page.posts[1]);
  add.receipts = [];
  await assert.rejects(new Client(origin).get(post));
  await assert.rejects(new Client(origin).get(botPost));
});

for (const change of ["revocation", "lock"]) {
  test("bot scope and exact archive proofs survive " + change, async t => {
    const root = key(), admin = key(), backup = key(), device = key(), bot = key();
    const binding = "B".repeat(48);
    const feed = relay(t, root, [admin], [
      "komorebi/passkey/v1", root.id, [admin.id], [device.id], null, false, backup.key, binding,
    ], { independent: true, writers: [device.key], recovery: backup.key, binding });
    const proof = id => hash(id + bot.id);
    const before = feed.post(bot, "before approval");
    feed.decide(["bot", admin.key, [bot.id, true], [proof(before)]], [admin]);
    const epoch = feed.head;
    const text = feed.post(bot, "announcement");
    const reply = feed.post(bot, "reply", epoch, [text]);
    const repost = feed.post(bot, "repost", epoch, [text, root.id]);
    const photo = feed.post(bot, "image reply", epoch, [text, null, hash("image")]);
    const unknown = feed.post(key(), "unapproved");
    const omitted = feed.post(bot, "not in archive");
    const client = new Client(origin);
    const check = async (expected, denied) => {
      const page = await client.list({ author: root.id });
      assert.deepEqual(page.posts.map(p => p.id), expected);
      assert.equal(page.skipped, denied.length);
      assert.equal(page.posts[1].replyTo, text);
      for (const post of page.posts) {
        assert.equal(post.author, root.id);
        assert.deepEqual(await client.get(post.id), post);
      }
      for (const id of denied) await assert.rejects(client.get(id));
    };
    const denied = [before, repost, photo, unknown];
    await check([text, reply, omitted], denied);

    // Even exact proofs cannot extend a bot's scope to images or reposts.
    const archive = [text, reply, repost, photo].map(proof).sort();
    const action = change === "lock" ? ["visibility", admin.key, true] : ["bot", admin.key, [bot.id, false]];
    feed.decide([...action, archive], [admin]);
    const fresh = feed.post(bot, "unauthorized current post");
    const replay = feed.post(bot, "reused approval", epoch);
    denied.push(omitted, fresh, replay);
    await check([text, reply], denied);
    if (change === "lock") {
      feed.decide(["visibility", admin.key, false, [proof(fresh)]], [admin]);
      const resumed = feed.post(bot, "after unlocking");
      await check([text, reply, resumed], denied);
    }
  });
}
