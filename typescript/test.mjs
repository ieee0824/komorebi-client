import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { validPostBody } from "./dist/post-text.js";
import { Client, generateSeed } from "./dist/index.js";

test("URL boundaries match the Go client", () => {
  const cases = JSON.parse(readFileSync(new URL("../test/post-text.json", import.meta.url), "utf8"));
  for (const {text, characters} of cases) {
    const full = "あ".repeat(180 - characters) + text;
    assert.equal(validPostBody(full), true, text);
    assert.equal(validPostBody("あ" + full), false, text);
  }
});

test("signed URLs use a separate byte and count budget", async t => {
  const client=new Client("https://example.invalid");
  let event;
  t.mock.method(globalThis,"fetch",async(url,opts)=>{
    if(url.includes("/owners/"))return Response.json({pending:[]});
    if(url.includes("/visibility/"))return Response.json({locked:false,version:0});
    if(opts.body)event=JSON.parse(opts.body);
    return Response.json(event);
  });
  const seed=generateSeed();
  const link="https://example.test/"+"葉".repeat(675)+"xy";
  const full="🌱".repeat(175)+(" "+link).repeat(5);
  const send=body=>client.publish(seed,{name:"A",body,visibilityVersion:0});
  for(const body of [link,full]){
    const post=await send(body);
    assert.equal((await client.get(post.id)).body,body);
  }
  const legacy = "https://a.test/ ".repeat(6);
  const key = ml_dsa65.keygen(seed);
  const account = await digest(key.publicKey);
  const wire = JSON.stringify(["komorebi/public-post/v2", account, 1, "A", legacy, account]);
  event = {id: await digest(Buffer.from(wire)), wire, key: b64(key.publicKey), signature: sign(key, wire)};
  assert.equal((await client.get(event.id)).body, legacy);
  const calls=fetch.mock.callCount();
  for(const body of [full+"。",link+"x",legacy,"https://user@a.test/"+"a".repeat(180)]){
    await assert.rejects(send(body),/invalid draft/);
  }
  assert.equal(fetch.mock.callCount(),calls);
});

test("signed posts, tampering and invalid input", async t => {
  const c = new Client("https://example.invalid");
  let event;
  t.mock.method(globalThis, "fetch", async (url, options) => {
    if (url.includes("/owners/")) return Response.json({pending:[]});
    if (url.includes("/visibility/")) return Response.json({locked:false,version:0});
    if (options.body) {
      event = JSON.parse(options.body);
      return Response.json({id:event.id});
    }
    return Response.json(event);
  });
  const seed = generateSeed();
  const draft = {name:"A",body:"🌱".repeat(180),visibilityVersion:0};
  const p = await c.publish(seed,draft);
  assert.deepEqual(await c.get(p.id),p);
  event.signature = "A".repeat(4412);
  await assert.rejects(c.get(p.id));
  await assert.rejects(c.publish(seed,{...draft,body:draft.body+"!"}));
  await assert.rejects(c.list({before:"a",since:"b"}));
  assert.equal(fetch.mock.callCount(),7);
});

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
const b64 = b => Buffer.from(b).toString("base64");
const digest = async b => Buffer.from(await crypto.subtle.digest("SHA-256",b)).toString("hex");
const sign = (k,wire) => b64(ml_dsa65.sign(new TextEncoder().encode(wire),k.secretKey));

test("HTTP only for loopback", () => {
  for (const u of ["http://localhost:8081","http://127.0.0.1","http://[::1]","https://example.org"]) new Client(u);
  for (const u of ["http://example.org","http://localhost.example.org","http://192.168.1.1","http://localhost@example.org","http://[::]"]) {
    assert.throws(()=>new Client(u));
    assert.throws(()=>new Client("https://example.org",u));
  }
});

test("blocked visibility never sends a post, including rollback", async t => {
  const seed = generateSeed(), k = ml_dsa65.keygen(seed);
  const account = await digest(k.publicKey);
  const client = new Client("https://mirror.invalid","https://authority.invalid");
  let visibility = {}, posts = 0;
  t.mock.method(globalThis,"fetch",async (url,opts)=>{
    assert.equal(new URL(url).origin,"https://authority.invalid");
    if (opts.body) { posts++; return Response.json(JSON.parse(opts.body)); }
    return Response.json(url.includes("/owners/") ? {pending:[]} : visibility);
  });
  const send = visibilityVersion => client.publish(seed,{name:"Alice",body:"hello",visibilityVersion});
  const set = (version,locked,signer=k) => {
    const wire = JSON.stringify(["komorebi/visibility/v1",account,version,locked]);
    visibility = {version,locked,record:{wire,key:b64(k.publicKey),signature:sign(signer,wire)}};
  };
  await assert.rejects(send(0));
  set(1,false,ml_dsa65.keygen()); await assert.rejects(send(1));
  set(1,true); await assert.rejects(send(1));
  visibility = {locked:false,version:0}; await assert.rejects(send(0));
  set(2,false); await assert.rejects(send(0));
  assert.equal(posts,0);
  await send(2);
  assert.equal(posts,1);
});

test("retired roots require finalized history, even after rollback", async t=>{
  const seed = generateSeed(), root = ml_dsa65.keygen(seed);
  const client = new Client("https://example.invalid");
  const events = [];
  let owners = {pending:[]};
  t.mock.method(globalThis,"fetch",async (url,opts)=>{
    if (url.includes("/owners/")) return Response.json(owners);
    if (url.includes("/visibility/")) return Response.json({locked:false,version:0});
    if (opts.body) { events.push(JSON.parse(opts.body)); return Response.json(events.at(-1)); }
    return Response.json(url.endsWith(events[1].id) ? events[1] :
      {events,head:events[1].id,delta:false,next:""});
  });
  const send = ()=>client.publish(seed,{name:"A",body:"hello",visibilityVersion:0});
  const first = await send(), second = await send();
  const voters = Array.from({length:4},()=>ml_dsa65.keygen());
  const ids = await Promise.all(voters.map(k=>digest(k.publicKey)));
  const wire = JSON.stringify(["komorebi/owners/v2",first.author,ids,[first.id]]);
  owners = {record:{root:b64(root.publicKey),voters:voters.map(k=>b64(k.publicKey)),history:[first.id],
    signature:sign(root,wire),receipts:voters.map(k=>({key:b64(k.publicKey),signature:sign(k,wire)}))}};
  const page = await client.list();
  assert.deepEqual(page.posts,[first]);
  assert.equal(page.skipped,1);
  await assert.rejects(client.get(second.id));
  await assert.rejects(send());
  owners.record.history = [second.id];
  await assert.rejects(client.get(second.id));
  owners = {pending:[]};
  await assert.rejects(client.get(second.id));
  assert.equal(events.length,2);
});
