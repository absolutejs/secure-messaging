import { capture } from "./capture";
import { beforeEach, describe, expect, test } from "bun:test";
import {
  clearMessagingHealthLog,
  createSecureMessagingHealthChecks,
  type SecureMessagingHealthCheckName,
  type SecureMessagingHealthOptions,
} from "../src/health";
import { createSurface } from "./surface";

beforeEach(() => clearMessagingHealthLog());

const run = async (
  name: SecureMessagingHealthCheckName,
  options: SecureMessagingHealthOptions = {},
) => {
  const check = createSecureMessagingHealthChecks({
    graceMs: 0,
    ...options,
  }).find((entry) => entry.name === name);
  if (!check) throw new Error(`no check ${name}`);
  return check.check();
};

const send = (surface: ReturnType<typeof createSurface>, id: string) =>
  surface.client.send({
    conversationId: "conversation-1",
    expectedSecurityEpoch: 0,
    id,
    plaintext: new TextEncoder().encode("hello"),
    purpose: "chat.message",
    ttlMs: 500,
  });

describe("secure messaging health", () => {
  test("quiet is never broken; the outbox check comes with a store", async () => {
    expect(
      createSecureMessagingHealthChecks().map((check) => check.name),
    ).toEqual([
      "messaging_delivery",
      "messaging_inbox",
      "messaging_store",
      "messaging_directory",
    ]);
    const checks = createSecureMessagingHealthChecks({
      graceMs: 0,
      store: createSurface().store,
    });
    expect(checks.map((check) => check.name)).toContain("messaging_outbox");
    for (const check of checks) {
      expect((await check.check()).status).toBe("pass");
      expect(check.describe?.source).toBe("@absolutejs/secure-messaging");
    }
  });

  test("a working round trip passes every check", async () => {
    const surface = createSurface();
    await surface.client.createConversation("conversation-1");
    await send(surface, "message-1");
    await capture(surface.client);
    for (const name of [
      "messaging_delivery",
      "messaging_inbox",
      "messaging_store",
    ] as const) {
      const result = await run(name);
      expect(result.status).toBe("pass");
      expect(result.observed?.successes).toBeGreaterThan(0);
    }
  });

  test("failed sends wait in the outbox, fail delivery, then warn the outbox", async () => {
    const surface = createSurface();
    await surface.client.createConversation("conversation-1");
    surface.setDeliveryFailure(true);
    for (const id of ["message-1", "message-2", "message-3"])
      expect((await send(surface, id)).delivery).toBe("queued");
    const delivery = await run("messaging_delivery");
    expect(delivery.status).toBe("fail");
    expect(delivery.message).toStartWith(
      "Calling the delivery service failed 3 times in a row",
    );
    expect(delivery.observed?.failing).toEqual(["send"]);

    let at = Date.now();
    const checks = createSecureMessagingHealthChecks({
      graceMs: 0,
      now: () => at,
      store: surface.store,
    });
    const outboxCheck = checks.find(
      (check) => check.name === "messaging_outbox",
    );
    if (!outboxCheck) throw new Error("no outbox check");
    const outbox = () => outboxCheck.check();
    expect((await outbox()).message).toBe("3 queued, delivering");
    at += 16 * 60_000;
    const stale = await outbox();
    expect(stale.status).toBe("warn");
    expect(stale.message).toBe(
      "3 messages have waited in the outbox for over 15 min (is the delivery service reachable, and is flushOutbox called?)",
    );

    surface.setDeliveryFailure(false);
    await surface.client.flushOutbox();
    expect((await outbox()).status).toBe("pass");
    await send(surface, "message-4");
    expect((await run("messaging_delivery")).status).not.toBe("fail");
  });

  test("a message that can't be accepted fails the inbox, not delivery", async () => {
    const surface = createSurface();
    await surface.client.createConversation("conversation-1");
    surface.setQueue([
      {
        bytes: new Uint8Array(8_192),
        conversationId: "conversation-1",
        id: "too-big",
        kind: "application",
      },
    ]);
    for (let attempt = 0; attempt < 3; attempt += 1)
      await expect(capture(surface.client)).rejects.toThrow("invalid");
    const inbox = await run("messaging_inbox");
    expect(inbox.status).toBe("fail");
    expect(inbox.message).toContain("stops every receive");
    expect(JSON.stringify(inbox)).not.toContain("conversation-1");
    expect((await run("messaging_delivery")).status).toBe("pass");
  });

  test("calling receive twice at once is the app's mistake, not the inbox's", async () => {
    const surface = createSurface();
    await surface.client.createConversation("conversation-1");
    const first = capture(surface.client);
    await expect(capture(surface.client)).rejects.toThrow("Concurrent");
    await first;
    expect((await run("messaging_inbox")).observed?.failures).toBe(0);
  });

  test("a store that goes down fails the store check", async () => {
    const surface = createSurface();
    surface.setStoreFailure(true);
    for (let attempt = 0; attempt < 3; attempt += 1)
      await expect(surface.client.flushOutbox()).rejects.toThrow();
    const store = await run("messaging_store");
    expect(store.status).toBe("fail");
    expect(store.message).toContain("it can't be reached");
    expect(store.observed?.failing).toEqual(["listOutbox"]);
    const unreadable = await run("messaging_outbox", { store: surface.store });
    expect(unreadable.message).toBe("The outbox couldn't be read");
  });

  test("a KeyPackage directory that can't be reached fails its check", async () => {
    const surface = createSurface();
    await surface.client.createConversation("conversation-1");
    surface.setDirectoryFailure(true);
    for (let attempt = 0; attempt < 3; attempt += 1)
      await expect(
        surface.client.invite({
          deviceId: "bob",
          enrollmentRevision: 1,
          conversationId: "conversation-1",
          identityId: "bob",
          ttlMs: 500,
        }),
      ).rejects.toThrow();
    const directory = await run("messaging_directory");
    expect(directory.status).toBe("fail");
    expect(directory.observed?.failing).toEqual(["lookup"]);
  });
});
