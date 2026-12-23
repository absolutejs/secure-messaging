import { test, expect } from "bun:test";
import { createSurface, credential } from "./surface";
import { capture } from "./capture";
import {
  encodeSecureMessagingWelcomeFrame,
  SECURE_MESSAGING_FRAME_CONTRACT,
} from "../src";
const msg = {
  id: "m",
  conversationId: "c",
  plaintext: Uint8Array.of(1),
  purpose: "test",
  ttlMs: 500,
};
const evidence = {
  conversationId: "c",
  reason: "administrative decision",
  evidence: "case",
};
test("competing workers cannot invoke handlers using stale state", async () => {
  for (const kind of ["read-only", "write"] as const) {
    const f = createSurface();
    await f.client.createConversation("c");
    const stale = f.restart();
    await stale.loadConversation("c");
    await f.client.send(msg);
    let calls = 0;
    const handle = async () => {
      calls++;
      return [];
    };
    await expect(
      stale.receiveAndHandle(
        kind === "read-only"
          ? { kind, handle }
          : {
              kind,
              authorize: async () => ({
                authorizationId: "one",
                expiresAt: 1450,
              }),
              ledger: {
                durable: true,
                protected: true,
                execute: async (_, run) => run("test"),
              },
              handle,
            },
      ),
    ).rejects.toThrow("reload");
    expect(calls).toBe(0);
  }
});
test("revocation survives restart, rejects cached state and requires verified fresh join", async () => {
  const f = createSurface();
  await f.client.createConversation("c");
  const other = f.restart();
  await other.reviewConversation({ ...evidence, decision: "revoke" });
  expect((await other.inspectConversation("c"))?.revoked).toBe(true);
  await expect(f.client.send(msg)).rejects.toThrow();
  await expect(other.createConversation("c")).rejects.toThrow();
  await expect(other.loadConversation("c")).rejects.toThrow();
  const frame = {
    contract: SECURE_MESSAGING_FRAME_CONTRACT,
    conversationId: "c",
    createdAt: 1000,
    expiresAt: 1500,
    id: "welcome-new",
    kind: "welcome" as const,
    recipientDeviceId: credential.deviceId,
    securityMode: "strict-e2ee" as const,
    welcomeBytes: new TextEncoder().encode("c"),
  };
  f.setQueue([
    {
      id: frame.id,
      conversationId: "c",
      kind: "welcome",
      recipientDeviceId: credential.deviceId,
      bytes: encodeSecureMessagingWelcomeFrame(frame),
    },
  ]);
  await expect(capture(other)).rejects.toThrow();
  f.setJoin(true);
  expect((await capture(other)).joined).toEqual(["c"]);
  await expect(f.restart().loadConversation("c")).resolves.toBeUndefined();
});
test("untracked state needs audited adoption, drift requires stopped-worker review", async () => {
  const f = createSurface();
  await f.store.commit({
    conversation: {
      conversationId: "c",
      revision: 1,
      status: "active",
      securityMode: "strict-e2ee",
      sealedState: new TextEncoder().encode("c"),
    },
  });
  await expect(f.client.loadConversation("c")).rejects.toThrow("adoption");
  await f.client.reviewConversation({ ...evidence, decision: "adopt" });
  await f.client.loadConversation("c");
  await expect(
    f.client.reviewConversation({ ...evidence, decision: "adopt" }),
  ).rejects.toThrow();
  await f.store.removeConversation("c", 1);
  await expect(f.client.send(msg)).rejects.toThrow("drift");
  const { claim } = (await f.client.inspectConversation("c"))!;
  expect(claim).toBeTruthy();
  const r = { ...evidence, decision: "recover" as const, claim };
  await expect(f.client.reviewConversation(r)).rejects.toThrow();
  f.setStopped(true);
  await f.client.reviewConversation(r);
  await expect(f.client.reviewConversation(r)).rejects.toThrow();
  expect((await f.client.inspectConversation("c"))?.revoked).toBe(true);
});
test("queued work is never sent after out-of-band deletion", async () => {
  const f = createSurface();
  await f.client.createConversation("c");
  f.setDeliveryFailure(true);
  await f.client.send(msg);
  expect(await f.store.removeConversation("c", 2)).toBe(true);
  f.setDeliveryFailure(false);
  await expect(f.restart().flushOutbox()).rejects.toThrow("drift");
  expect(f.getQueue()).toHaveLength(0);
});
test("expired never-sent applications are discarded with audit, uncertain sends remain blocked", async () => {
  const f = createSurface();
  await f.client.createConversation("c");
  f.setPermission(false);
  await f.client.send(msg);
  f.setNow(1500);
  expect((await f.client.flushOutbox()).blocked).toHaveLength(0);
  expect(f.audit.some((a) => a.includes("discard-never-sent"))).toBe(true);
  expect(f.pending.size).toBe(0);
});
test("a held conversation cannot be concurrently mutated even after time passes", async () => {
  const f = createSurface();
  await f.client.createConversation("c");
  await f.client.send(msg);
  const other = f.restart();
  await other.loadConversation("c");
  const ready = Promise.withResolvers<void>(),
    done = Promise.withResolvers<void>();
  const active = f.client.receiveAndHandle({
    kind: "read-only",
    handle: async () => {
      ready.resolve();
      await done.promise;
      return [];
    },
  });
  await ready.promise;
  f.setNow(999999);
  await expect(other.send({ ...msg, id: "later" })).rejects.toThrow("busy");
  f.setNow(1100);
  done.resolve();
  await active;
  f.setDevice(false);
  await expect(f.client.sealConversation("c")).rejects.toThrow();
});
