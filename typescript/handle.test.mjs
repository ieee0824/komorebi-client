import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { Client } from "./dist/index.js";

const origin = "https://authority.invalid";
const mirror = "https://mirror.invalid";
const hash = data => createHash("sha256").update(data).digest("hex");
const b64 = bytes => Buffer.from(bytes).toString("base64");
function envelope(key, fields) {
  const wire = JSON.stringify(fields);
  return {wire, key:b64(key.publicKey), signature:b64(ml_dsa65.sign(Buffer.from(wire),key.secretKey))};
}
function claim(key, name, host = origin, account = hash(key.publicKey)) {
  return envelope(key, ["komorebi/name/v1", host, name, account]);
}

test("resolveHandle verifies exact signed names and remembers the first assignment", async t => {
  const client = new Client(mirror, origin + "/");
  const root = ml_dsa65.keygen(), other = ml_dsa65.keygen();
  const id = hash(root.publicKey);
  const exact = claim(root,"ast"), longer = claim(other,"ast_extra"), replacement = claim(other,"ast");
  let claims;
  const requests = t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, origin + "/relay/v1/names?prefix=ast");
    assert.equal(options.body, undefined);
    return Response.json(claims);
  });
  for (const input of ["", "ab", "@@ast", "@ast@host", "ast&author=abc", "a/b", "a".repeat(25)]) {
    await assert.rejects(client.resolveHandle(input));
  }
  assert.equal(requests.mock.callCount(), 0);
  for (claims of [null, [], [longer], [exact,replacement], [claim(root,"ast",mirror)],
    [claim(other,"ast",origin,id)], [exact,claim(other,"abc")], [{...exact,signature:longer.signature}]]) {
    await assert.rejects(client.resolveHandle("@ast"));
  }
  claims = [longer, exact];
  assert.equal(await client.resolveHandle("@ast"), id);
  claims = [replacement];
  await assert.rejects(client.resolveHandle("ast"), /different account/);
  claims = [exact];
  assert.equal(await client.resolveHandle("ast"), id);
});

test("list resolves @handles at the trusted authority and filters posts returned by the mirror", async t => {
  const client = new Client(mirror, origin);
  const root = ml_dsa65.keygen(), other = ml_dsa65.keygen();
  const id = hash(root.publicKey);
  const posts = [root, other].map(key => {
    const e = envelope(key, ["komorebi/public-post/v2",hash(key.publicKey),1,"Alice","hello","a".repeat(64)]);
    return {...e, id:hash(e.wire)};
  });
  const results = new Map([
    [origin + "/relay/v1/names?prefix=ast", [claim(root, "ast")]],
    [mirror + "/relay/v1/posts?author=" + id, {events:posts,head:posts[0].id,delta:false,next:""}],
    [origin + "/relay/v1/owners/" + id + "?height=0", {pending:[]}],
    [origin + "/relay/v1/visibility/" + id, {locked:false,version:0}],
  ]);
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(options.body, undefined);
    assert.ok(results.has(url), "unexpected request to " + url);
    return Response.json(results.get(url));
  });
  const query = Object.freeze({author:"@ast"});
  const page = await client.list(query);
  assert.deepEqual(page.posts.map(p => p.id), [posts[0].id]);
  assert.equal(page.skipped, 1);
});
