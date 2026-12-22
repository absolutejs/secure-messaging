import { test, expect } from "bun:test";
import type {
  MessagingHandler,
  MessagingReplyLedger,
  MessagingReplyRecord,
} from "../src";
import { createSurface } from "./surface";
async function fixture() {
  const f = createSurface();
  await f.client.createConversation("c");
  const send = (id = "m") =>
    f.client.send({
      id,
      conversationId: "c",
      plaintext: Uint8Array.of(1),
      purpose: "test",
      ttlMs: 500,
    });
  return { ...f, send };
}
function action() {
  let count = 0,
    fail = false,
    allow = true;
  const records = new Map<
    string,
    { fingerprint: string; result?: MessagingReplyRecord }
  >();
  const ledger: MessagingReplyLedger = {
    durable: true,
    protected: true,
    execute: async ({ approval, fingerprint }, run) => {
      const k = approval.businessKey;
      const prior = records.get(k);
      if (prior) {
        if (prior.fingerprint !== fingerprint || !prior.result)
          throw Error("review");
        return structuredClone(prior.result);
      }
      records.set(k, { fingerprint });
      const result = await run(k);
      records.set(k, { fingerprint, result: structuredClone(result) });
      return result;
    },
  };
  const handler: MessagingHandler = {
    kind: "write",
    ledger,
    authorize: async () =>
      allow ? { authorizationId: "once", expiresAt: 1450 } : undefined,
    handle: () => {
      count++;
      if (fail) throw Error("private error");
      return [
        {
          id: "reply",
          purpose: "reply",
          ttlMs: 200,
          plaintext: Uint8Array.of(2),
        },
      ];
    },
  };
  return {
    handler,
    count: () => count,
    fail: () => (fail = true),
    revoke: () => (allow = false),
  };
}
test("commit failure reuses protected replies and cannot repeat an effect", async () => {
  const f = await fixture(),
    a = action();
  await f.send();
  f.setCommitFailure(true);
  await expect(f.client.receiveAndHandle(a.handler)).rejects.toThrow();
  f.setCommitFailure(false);
  const other = f.restart();
  await other.loadConversation("c");
  expect((await other.receiveAndHandle(a.handler)).handled).toEqual(["m"]);
  expect(a.count()).toBe(1);
  expect(f.getQueue().map((x) => x.id)).toEqual(["m", "reply"]);
});
test("competing clients and a lost cursor ack cannot repeat an effect", async () => {
  const f = await fixture(),
    a = action();
  await f.send();
  const other = f.restart();
  await other.loadConversation("c");
  f.setAckFailure(true);
  f.setDeliveryFailure(true);
  await Promise.allSettled([
    f.client.receiveAndHandle(a.handler),
    other.receiveAndHandle(a.handler),
  ]);
  f.setAckFailure(false);
  const third = f.restart();
  await third.loadConversation("c");
  expect((await third.receiveAndHandle(a.handler)).duplicates).toEqual(["m"]);
  expect(a.count()).toBe(1);
});
test("uncertain handler failures stay fenced and sanitized", async () => {
  const f = await fixture(),
    a = action();
  a.fail();
  await f.send();
  for (let i = 0; i < 2; i++) {
    await expect(f.client.receiveAndHandle(a.handler)).rejects.toThrow(
      "Application handling failed",
    );
    await f.client.loadConversation("c");
  }
  expect(f.acknowledgements).toEqual([]);
  expect(a.count()).toBe(1);
});
test("rejects unclassified work and revoked grants", async () => {
  const f = await fixture(),
    a = action();
  a.revoke();
  await f.send();
  expect(f.client).not.toHaveProperty("receive");
  await expect(
    f.client.receiveAndHandle((() => []) as never),
  ).rejects.toThrow();
  await expect(f.client.receiveAndHandle(a.handler)).rejects.toThrow();
  expect(a.count()).toBe(0);
});
test("denials survive restart, block followers and need a single reviewed release", async () => {
  const f = await fixture();
  f.setPermission(false);
  await f.send();
  await f.send("next");
  f.setPermission(true);
  const c = f.restart(),
    result = await c.flushOutbox();
  expect(result.blocked[0]?.reason).toBe("denied");
  expect(f.getQueue()).toHaveLength(0);
  const r = {
    ...result.blocked[0]!,
    decision: "release" as const,
    reason: "verified",
    evidence: "permission",
  };
  await c.reviewOutbox(r);
  await expect(c.reviewOutbox(r)).rejects.toThrow();
  await c.flushOutbox();
  expect(f.getQueue().map((m) => m.id)).toEqual(["m", "next"]);
});
test("a lost send acknowledgement retries identical bytes, expiry requires discard", async () => {
  const f = await fixture();
  f.loseSendAck(true);
  await f.send();
  f.loseSendAck(false);
  await f.client.flushOutbox();
  expect(f.getQueue()).toHaveLength(1);
  f.setDeliveryFailure(true);
  await f.send("late");
  f.setDeliveryFailure(false);
  f.setNow(1500);
  const r = await f.client.flushOutbox();
  expect(r.delivered).toEqual([]);
  expect(r.blocked[0]?.reason).toBe("expired");
  const input = { ...r.blocked[0]!, reason: "expired", evidence: "audit" };
  await expect(
    f.client.reviewOutbox({ ...input, decision: "release" }),
  ).rejects.toThrow();
  await f.client.reviewOutbox({ ...input, decision: "discard" });
  expect(f.pending.size).toBe(0);
});
