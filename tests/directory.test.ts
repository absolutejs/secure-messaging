import { test, expect } from "bun:test";
import {
  createMessagingDirectory,
  importMessagingRecoveryHistory,
  createSyntheticEnrollmentStore,
  type DirectoryAuthority,
} from "../src";
const credential = (deviceId: string, n: number) => ({
  deviceId,
  identityId: "user",
  issuedAt: 1,
  expiresAt: 3000,
  bytes: Uint8Array.of(n),
});
const a = credential("one", 1),
  b = credential("two", 2);
const item = (id: string, n: number) => ({
  id,
  bytes: Uint8Array.of(n),
  protocol: "test",
  expiresAt: 2000,
  credential: b,
});
async function fixture(verifyContinuity = async () => true) {
  let allow = true,
    now = 1000,
    approval = "first";
  const store = createSyntheticEnrollmentStore();
  const authority: DirectoryAuthority = {
    authorize: async () => allow,
    approve: async () => approval,
    verifyEnrollment: async () => true,
    verifyPackage: async () => true,
  };
  const setup = (deviceId: string, revision = 1, tenantId = "tenant") =>
    createMessagingDirectory({
      recovery: { independent: true, verifyContinuity },
      tenantId,
      store,
      authority,
      actor: { identityId: "user", deviceId, revision },
      now: () => now,
      synthetic: true,
    });
  const first = setup("one"),
    second = setup("two");
  await first.enroll(a, 1, "verified");
  await second.enroll(b, 1, "verified");
  const request = {
    action: "invite" as const,
    conversationId: "room",
    target: second.actor,
    lost: [],
  };
  return {
    first,
    store,
    second,
    request,
    setup,
    authority,
    setApproval: (v: string) => (approval = v),
    deny: () => (allow = false),
    expire: () => (now = 2000),
  };
}
test("one durable consumption across competing conversations and fresh approvals after interruption", async () => {
  const f = await fixture();
  await f.second.publish(item("first", 1));
  const results = await Promise.allSettled(
    [f.first, f.setup("one")].map((d, i) =>
      d.claim({ ...f.request, conversationId: "c" + i }),
    ),
  );
  expect(results.filter((x) => x.status === "fulfilled")).toHaveLength(1);
  expect(await f.first.inspect("first")).toMatchObject({ outcome: "consumed" });
  await expect(f.first.claim(f.request)).rejects.toThrow();
  await f.first.finish("first", "interrupted");
  await expect(f.second.publish(item("new-id", 1))).rejects.toThrow();
  await expect(f.second.publish(item("first", 2))).rejects.toThrow();
  await f.second.publish(item("next", 2));
  await expect(f.first.claim(f.request)).rejects.toThrow();
  f.setApproval("second");
  const { claim } = await f.first.claim(f.request);
  await expect(
    f.first.recheck({ ...claim, conversationId: "other" }),
  ).rejects.toThrow();
  await f.first.finish("second", "committed");
  await expect(f.first.recheck(claim)).rejects.toThrow();
});
test("host denial or expiry during approval prevents consumption", async () => {
  for (const mode of ["deny", "expire"]) {
    const f = await fixture();
    await f.second.publish(item("first", 1));
    f.authority.approve = async () => {
      f[mode as "deny" | "expire"]();
      return "late";
    };
    await expect(f.first.claim(f.request)).rejects.toThrow();
  }
});
test("unverified enrollment, cross-tenant use, stale revision and credential reuse fail", async () => {
  const f = await fixture();
  const bound = await f.first.check(a, "room", [b]);
  const other = f.setup("one", 1, "other");
  await expect(other.lookup(f.second.actor)).rejects.toThrow();
  await f.second.publish(item("first", 1));
  await f.second.revoke(f.second.actor, "lost");
  await expect(f.second.publish(item("more", 2))).rejects.toThrow();
  await expect(f.first.check(a, "room", [b])).rejects.toThrow();
  await expect(f.first.enroll(b, 2, "old")).rejects.toThrow();
  f.authority.verifyEnrollment = async () => false;
  await expect(
    f.first.enroll(credential("two", 3), 2, "unknown"),
  ).rejects.toThrow();
  f.authority.verifyEnrollment = async () => true;
  await f.first.enroll(credential("two", 3), 2, "new");
  await expect(f.first.dispatch("room", bound)).rejects.toThrow();
  await expect(f.first.lookup(f.second.actor)).rejects.toThrow();
  await expect(
    f.first.claim({ ...f.request, target: f.setup("two", 2).actor }),
  ).rejects.toThrow();
});
test("recovery requires the exact revoked credential and a fresh package", async () => {
  const f = await fixture();
  const lost = credential("lost", 4);
  await f.first.enroll(lost, 1, "prior");
  const req = {
    ...f.request,
    action: "recover" as const,
    requestId: "r",
    lost: [lost],
  };
  await f.second.publish(item("first", 1));
  await expect(f.first.claim(req)).rejects.toThrow();
  await f.first.revoke(f.setup("lost").actor, "lost");
  await expect(
    f.first.claim({ ...req, lost: [credential("lost", 5)] }),
  ).rejects.toThrow();
  const { claim } = await f.first.claim(req);
  await f.second.publish(item("fresh", 9));
  f.setApproval("fresh-approval");
  await expect(f.first.claim(req)).rejects.toThrow();

  await f.first.recheck(claim);
  f.expire();
  await expect(f.first.recheck(claim)).rejects.toThrow();
});
test("a revoked package is unusable even if the worker already holds a claim", async () => {
  const f = await fixture();
  await f.second.publish(item("first", 1));
  const { claim } = await f.first.claim(f.request);
  await f.second.revoke(f.second.actor, "lost");
  await expect(f.first.recheck(claim)).rejects.toThrow();
});

test("invitation identity and content stay consumed independently", async () => {
  const f = await fixture();
  const invite = f.first.continuity.consumeInvitation;
  await invite("room", "welcome", "frame", "content");
  await expect(
    invite("room", "welcome", "changed", "new-content"),
  ).rejects.toThrow();
  await expect(
    invite("room", "new-id", "changed", "content"),
  ).rejects.toThrow();
});
test("authority outage blocks reads and consumption, offline import fences old invitations", async () => {
  let live = true;
  const { first, store } = await fixture(async () => live);
  const history = {
    tenantId: "tenant",
    actorId: "reviewer",
    evidence: "audit-1",
    recoveryRequestIds: ["old"],
    invitations: [
      { deviceId: "one", messageId: "old", welcomeBytes: Uint8Array.of(1) },
    ],
  };
  live = false;
  await expect(first.continuity.read("head")).rejects.toThrow();
  await expect(
    first.continuity.consumeInvitation("room", "old", "frame", "welcome"),
  ).rejects.toThrow();
  expect(await importMessagingRecoveryHistory(store, history)).toBe(3);
  expect(await importMessagingRecoveryHistory(store, history)).toBe(0);
  live = true;
  await expect(
    first.continuity.consumeInvitation("room", "old", "frame", "other"),
  ).rejects.toThrow();
  await expect(
    first.continuity.consumeInvitation(
      "room",
      "new",
      "frame",
      new Bun.CryptoHasher("sha256").update(Uint8Array.of(1)).digest("hex"),
    ),
  ).rejects.toThrow();
});
