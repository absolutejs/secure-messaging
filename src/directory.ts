import type { DeviceCredential, E2EEKeyPackage } from "@absolutejs/e2ee";
import { SecureMessagingProtocolError } from "./errors";

export type EnrollmentTarget = {
  identityId: string;
  deviceId: string;
  revision: number;
};
export type EnrollmentTransaction = {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
};
export type EnrollmentStore = {
  durability: "durable" | "synthetic";
  transaction<T>(
    tenantId: string,
    fn: (tx: EnrollmentTransaction) => Promise<T>,
  ): Promise<T>;
};
type Member = EnrollmentTarget & { fingerprint: string };
type Device = Member & {
  revoked: boolean;
  credential: string;
  pending: string[];
};
export type DirectoryRequest = {
  conversationId: string;
  action: "invite" | "recover";
  target: EnrollmentTarget;
  lost: DeviceCredential[];
  requestId?: string;
};
type Claim = DirectoryRequest & { approvalId: string; packageId: string };
export type DirectoryAuthority = {
  authorize: (input: {
    tenantId: string;
    actor: EnrollmentTarget;
    action:
      | "enroll"
      | "revoke"
      | "publish"
      | "read"
      | "claim"
      | "use"
      | "dispatch"
      | "application"
      | "inspect";
    target: EnrollmentTarget;
    conversationId?: string;
    evidence?: string;
    credential?: DeviceCredential;
    request?: DirectoryRequest;
    packageId?: string;
    packageDigest?: string;
    approvalId?: string;
  }) => Promise<boolean>;
  verifyEnrollment: (input: {
    tenantId: string;
    credential: DeviceCredential;
    revision: number;
    evidence: string;
  }) => Promise<boolean>;
  verifyPackage: (input: {
    tenantId: string;
    revision: number;
    keyPackage: E2EEKeyPackage;
  }) => Promise<boolean>;
  approve: (input: {
    tenantId: string;
    actor: EnrollmentTarget;
    request: DirectoryRequest;
    packageId: string;
    packageDigest: string;
  }) => Promise<string>;
};
type Options = {
  recovery: {
    independent: true;
    verifyContinuity: (input: {
      tenantId: string;
      actor: EnrollmentTarget;
    }) => Promise<boolean>;
  };
  tenantId: string;
  actor: EnrollmentTarget;
  store: EnrollmentStore;
  authority: DirectoryAuthority;
  now?: () => number;
  synthetic?: true;
};
function ensure(x: unknown): asserts x {
  if (!x)
    throw new SecureMessagingProtocolError(
      "Device enrollment or package authorization failed",
    );
}
const id = (s: string) =>
  typeof s === "string" &&
  s.trim().length > 0 &&
  s.length <= 512 &&
  !s.includes("\0");
const valid = (r: number) => Number.isSafeInteger(r) && r > 0;
const key = (...parts: string[]) => JSON.stringify(parts);
async function hash(b: Uint8Array) {
  return Array.from(
    new Uint8Array(await crypto.subtle.digest("SHA-256", Uint8Array.from(b))),
    (v) => v.toString(16).padStart(2, "0"),
  ).join("");
}
function encode(b: Uint8Array) {
  ensure(b instanceof Uint8Array && b.length && b.length <= 1048576);
  let s = "";
  for (let i = 0; i < b.length; i += 8192)
    s += String.fromCharCode(...b.subarray(i, i + 8192));
  return btoa(s);
}
const decode = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export const publicCredential = ({
  identityId,
  deviceId,
  issuedAt,
  expiresAt,
  bytes,
}: DeviceCredential): DeviceCredential => ({
  identityId,
  deviceId,
  issuedAt,
  ...(expiresAt === undefined ? {} : { expiresAt }),
  bytes: Uint8Array.from(bytes),
});
const pack = (c: DeviceCredential) =>
  JSON.stringify({ ...publicCredential(c), bytes: encode(c.bytes) });
function unpack(raw: string): DeviceCredential {
  const c = JSON.parse(raw);
  return { ...c, bytes: decode(c.bytes) };
}
const target = ({ identityId, deviceId, revision }: EnrollmentTarget) => ({
  identityId,
  deviceId,
  revision,
});
function validate(t: EnrollmentTarget) {
  ensure(id(t.deviceId) && id(t.identityId) && valid(t.revision));
}
function exact(a: EnrollmentTarget, b: EnrollmentTarget) {
  return (
    a.identityId === b.identityId &&
    a.deviceId === b.deviceId &&
    a.revision === b.revision
  );
}
export function createMessagingDirectory(options: Options) {
  const { tenantId, authority, store, now = Date.now } = options,
    actor = target(options.actor);
  validate(actor);
  ensure(
    options.recovery?.independent === true &&
      typeof options.recovery.verifyContinuity === "function",
  );
  const { verifyContinuity } = options.recovery;
  ensure(
    id(tenantId) &&
      (store.durability === "durable" ||
        (store.durability === "synthetic" && options.synthetic === true)),
  );
  const time = () => {
    const t = now();
    ensure(Number.isSafeInteger(t) && t >= 0);
    return t;
  };
  const fresh = (c: DeviceCredential) => {
    const t = time();
    ensure(
      Number.isSafeInteger(c.issuedAt) &&
        c.issuedAt >= 0 &&
        c.issuedAt <= t &&
        (c.expiresAt === undefined || (valid(c.expiresAt) && c.expiresAt > t)),
    );
  };
  const permit = async (
    action: Parameters<DirectoryAuthority["authorize"]>[0]["action"],
    t: EnrollmentTarget,
    extra: Partial<Parameters<DirectoryAuthority["authorize"]>[0]> = {},
  ) => {
    ensure(
      (await authority.authorize(
        structuredClone({
          ...extra,
          tenantId,
          actor,
          action,
          target: target(t),
        }),
      )) === true,
    );
  };
  const read = async (
    tx: EnrollmentTransaction,
    d: string,
  ): Promise<Device | null> =>
    JSON.parse((await tx.get(key("device", d))) ?? "null");
  async function active(tx: EnrollmentTransaction, t: EnrollmentTarget) {
    validate(t);
    const d = await read(tx, t.deviceId);
    ensure(d && exact(d, t) && d.revoked === false);
    fresh(unpack(d.credential));
    return d;
  }
  async function update(tx: EnrollmentTransaction, d: Device) {
    await tx.put(key("device", d.deviceId), JSON.stringify(d));
  }
  const run = async <T>(fn: (tx: EnrollmentTransaction) => Promise<T>) => {
    ensure(
      (await verifyContinuity({ tenantId, actor: target(actor) })) === true,
    );
    return store.transaction(tenantId, fn);
  };
  const lookup = async (t: EnrollmentTarget) => {
    const item = target(t);
    await permit("read", item);
    return run(async (tx) => {
      await active(tx, actor);
      return unpack((await active(tx, item)).credential);
    });
  };
  async function checkRequest(tx: EnrollmentTransaction, r: DirectoryRequest) {
    ensure(
      id(r.conversationId) &&
        (r.action === "invite"
          ? r.lost.length === 0
          : r.action === "recover" && r.lost.length > 0 && id(r.requestId!)),
    );
    await active(tx, actor);
    for (const c of r.lost) {
      ensure(
        c.identityId === r.target.identityId &&
          (await tx.get(key("revoked", c.deviceId, await hash(c.bytes)))) ===
            pack(c),
      );
    }
    return active(tx, r.target);
  }
  async function members(tx: EnrollmentTransaction, cs: DeviceCredential[]) {
    const result: Member[] = [];
    for (const c of cs) {
      const d = await read(tx, c.deviceId);
      ensure(d && d.credential === pack(c) && !d.revoked);
      fresh(c);
      result.push({ ...target(d), fingerprint: d.fingerprint });
    }
    return result;
  }
  return {
    tenantId,
    continuity: Object.freeze({
      read: (name: string) =>
        run((tx) => tx.get(key("continuity", actor.deviceId, name))),
      async change(
        name: string,
        expected: string | null,
        next: string,
        audit?: string,
      ) {
        return run(async (tx) => {
          const slot = key("continuity", actor.deviceId, name);
          if ((await tx.get(slot)) !== expected) return false;
          await tx.put(slot, next);
          if (audit)
            await tx.put(
              key(
                "continuity-audit",
                actor.deviceId,
                name,
                crypto.randomUUID(),
              ),
              audit,
            );
          return true;
        });
      },
      async consumeInvitation(
        conversationId: string,
        messageId: string,
        frameDigest: string,
        welcomeDigest: string,
      ) {
        ensure(
          id(conversationId) &&
            id(messageId) &&
            id(frameDigest) &&
            id(welcomeDigest),
        );
        await run(async (tx) => {
          await active(tx, actor);
          const slots = [
            key("welcome-id", actor.deviceId, messageId),
            key("welcome-content", actor.deviceId, welcomeDigest),
          ];
          for (const slot of slots) ensure((await tx.get(slot)) === null);
          for (const slot of slots)
            await tx.put(
              slot,
              JSON.stringify({
                actor,
                conversationId,
                messageId,
                frameDigest,
                welcomeDigest,
                at: time(),
              }),
            );
        });
      },
    }),
    actor: Object.freeze(actor),
    durability: store.durability,
    async enroll(
      credential: DeviceCredential,
      revision: number,
      evidence: string,
    ) {
      const c = publicCredential(credential),
        t = target({ ...c, revision });
      validate(t);
      ensure(id(evidence));
      fresh(c);
      await permit("enroll", t, { credential: c, evidence });
      ensure(
        (await authority.verifyEnrollment(
          structuredClone({ tenantId, credential: c, revision, evidence }),
        )) === true,
      );
      const fingerprint = await hash(c.bytes);
      await permit("enroll", t, { credential: c, evidence });
      await run(async (tx) => {
        const old = await read(tx, t.deviceId);
        ensure(
          old
            ? old.revoked &&
                old.identityId === c.identityId &&
                revision === old.revision + 1
            : revision === 1,
        );
        ensure((await tx.get(key("credential", fingerprint))) === null);
        fresh(c);
        await tx.put(
          key("credential", fingerprint),
          JSON.stringify({ actor, t, evidence, at: time() }),
        );
        await update(tx, {
          ...t,
          fingerprint,
          credential: pack(c),
          pending: [],
          revoked: false,
        });
      });
    },
    async revoke(input: EnrollmentTarget, evidence: string) {
      const t = target(input);
      validate(t);
      ensure(id(evidence));
      await permit("revoke", t, { evidence });
      await run(async (tx) => {
        const d = await read(tx, t.deviceId);
        ensure(d && exact(d, t) && !d.revoked);
        await tx.put(key("revoked", d.deviceId, d.fingerprint), d.credential);
        await tx.put(
          key("revocation", d.fingerprint),
          JSON.stringify({ actor, t, evidence, at: time() }),
        );
        await update(tx, { ...d, revoked: true, pending: [] });
      });
    },
    lookup,
    async check(
      local: DeviceCredential,
      conversationId?: string,
      roster?: DeviceCredential[],
    ) {
      const cs = [local, ...(roster ?? [])].map(publicCredential);
      await permit(roster ? "application" : "use", actor, { conversationId });
      return run(async (tx) => {
        await active(tx, actor);
        ensure(cs[0]?.deviceId === actor.deviceId);
        return members(tx, cs);
      });
    },
    async publish(input: E2EEKeyPackage) {
      ensure(
        input.bytes instanceof Uint8Array && input.bytes.length <= 1048576,
      );
      const p = {
        id: input.id,
        expiresAt: input.expiresAt,
        protocol: input.protocol,
        credential: publicCredential(input.credential),
        bytes: Uint8Array.from(input.bytes),
      };
      ensure(
        id(p.id) &&
          id(p.protocol) &&
          valid(p.expiresAt) &&
          p.expiresAt > time(),
      );
      const bytes = encode(p.bytes),
        digest = await hash(p.bytes);
      await run((tx) => active(tx, actor));
      await permit("publish", actor, {
        packageId: p.id,
        packageDigest: digest,
        credential: p.credential,
      });
      ensure(
        (await authority.verifyPackage(
          structuredClone({
            tenantId,
            revision: actor.revision,
            keyPackage: p,
          }),
        )) === true,
      );
      await permit("publish", actor, {
        packageId: p.id,
        packageDigest: digest,
        credential: p.credential,
      });
      await run(async (tx) => {
        const d = await active(tx, actor);
        ensure(
          d.credential === pack(p.credential) &&
            (await tx.get(key("id", p.id))) === null &&
            (await tx.get(key("bytes", digest))) === null,
        );
        d.pending = d.pending.filter(
          (raw) => JSON.parse(raw).expiresAt > time(),
        );
        ensure(d.pending.length < 16 && p.expiresAt > time());
        d.pending.push(
          JSON.stringify({
            bytes,
            digest,
            id: p.id,
            protocol: p.protocol,
            expiresAt: p.expiresAt,
          }),
        );
        await tx.put(key("id", p.id), digest);
        await tx.put(key("bytes", digest), p.id);
        await update(tx, d);
      });
    },
    async claim(input: DirectoryRequest) {
      const request = structuredClone(input);
      request.lost = request.lost.map(publicCredential);
      const peek = async (tx: EnrollmentTransaction) => {
        const d = await checkRequest(tx, request);
        const raw = d.pending.find((x) => JSON.parse(x).expiresAt > time());
        ensure(raw);
        return { raw, d };
      };
      await permit("read", request.target, {
        request,
        conversationId: request.conversationId,
      });
      const { raw } = await run(peek);
      const p = JSON.parse(raw);
      const approvalId = await authority.approve(
        structuredClone({
          tenantId,
          actor,
          request,
          packageId: p.id,
          packageDigest: p.digest,
        }),
      );
      ensure(id(approvalId));
      await permit("claim", request.target, {
        request,
        approvalId,
        packageId: p.id,
        packageDigest: p.digest,
        conversationId: request.conversationId,
      });
      return run(async (tx) => {
        const next = await peek(tx);
        ensure(
          next.raw === raw && (await tx.get(key("grant", approvalId))) === null,
        );
        ensure(p.expiresAt > time());
        const d = next.d;
        d.pending = d.pending.filter((x) => x !== raw);
        if (request.action === "recover") {
          const use = key("recovery-request", request.requestId!);
          ensure((await tx.get(use)) === null);
          await tx.put(use, approvalId);
        }
        const claim: Claim = { ...request, approvalId, packageId: p.id };
        const receipt = {
          actor,
          target: target(d),
          action: request.action,
          conversationId: request.conversationId,
          requestId: request.requestId,
          packageId: p.id,
          packageDigest: p.digest,
          expiresAt: p.expiresAt,
          lost: request.lost.map(pack),
          approvalId,
          at: time(),
          outcome: "consumed",
        };
        await tx.put(key("grant", approvalId), JSON.stringify(receipt));
        await update(tx, d);
        const keyPackage: E2EEKeyPackage = {
          id: p.id,
          bytes: decode(p.bytes),
          protocol: p.protocol,
          expiresAt: p.expiresAt,
          credential: unpack(d.credential),
        };
        return { claim, keyPackage };
      });
    },
    async recheck(input: Claim) {
      const r = structuredClone(input);
      await permit("use", r.target, {
        request: r,
        approvalId: r.approvalId,
        packageId: r.packageId,
        conversationId: r.conversationId,
      });
      await run(async (tx) => {
        await checkRequest(tx, r);
        const a = JSON.parse(
          (await tx.get(key("grant", r.approvalId))) ?? "null",
        );
        ensure(
          a &&
            exact(a.actor, actor) &&
            exact(a.target, r.target) &&
            a.action === r.action &&
            a.conversationId === r.conversationId &&
            a.packageId === r.packageId &&
            a.requestId === r.requestId &&
            a.expiresAt > time() &&
            JSON.stringify(a.lost) === JSON.stringify(r.lost.map(pack)) &&
            a.outcome === "consumed",
        );
      });
    },
    async finish(approvalId: string, outcome: "committed" | "interrupted") {
      ensure(outcome === "committed" || outcome === "interrupted");
      await run(async (tx) => {
        const k = key("grant", approvalId),
          a = JSON.parse((await tx.get(k)) ?? "null");
        ensure(a && exact(a.actor, actor) && a.outcome === "consumed");
        await tx.put(k, JSON.stringify({ ...a, outcome, finishedAt: time() }));
      });
    },
    async inspect(approvalId: string): Promise<unknown> {
      await permit("inspect", actor, { approvalId });
      return run(async (tx) =>
        JSON.parse((await tx.get(key("grant", approvalId))) ?? "null"),
      );
    },
    async dispatch(conversationId: string, bound: Member[]) {
      const list = structuredClone(bound);
      await permit("dispatch", actor, { conversationId });
      await run(async (tx) => {
        await active(tx, actor);
        ensure(list.length > 0);
        for (const t of list)
          ensure((await active(tx, t)).fingerprint === t.fingerprint);
      });
    },
  };
}
export type MessagingDirectory = ReturnType<typeof createMessagingDirectory>;

// Isolated fixtures only. Each transaction commits a copy on success.
export function createSyntheticEnrollmentStore(): EnrollmentStore {
  let tail = Promise.resolve();
  const tenants = new Map<string, Map<string, string>>();
  return {
    durability: "synthetic",
    transaction(tenant, fn) {
      const work = tail.then(async () => {
        const rows = new Map(tenants.get(tenant));
        const value = await fn({
          get: async (k) => rows.get(k) ?? null,
          put: async (k, v) => {
            rows.set(k, v);
          },
        });
        tenants.set(tenant, rows);
        return value;
      });
      tail = work.then(
        () => {},
        () => {},
      );
      return work;
    },
  };
}

// Administrative migration only. Never overwrite an existing consumption record.
export async function importMessagingRecoveryHistory(
  store: EnrollmentStore,
  input: {
    tenantId: string;
    actorId: string;
    evidence: string;
    recoveryRequestIds: string[];
    invitations: {
      deviceId: string;
      messageId: string;
      welcomeBytes: Uint8Array;
    }[];
  },
) {
  const { tenantId, actorId, evidence, recoveryRequestIds, invitations } =
    structuredClone(input);
  ensure(id(tenantId) && id(actorId) && id(evidence));
  const slots = new Set<string>();
  for (const request of recoveryRequestIds) {
    ensure(id(request));
    slots.add(key("recovery-request", request));
  }
  for (const { deviceId, messageId, welcomeBytes } of invitations) {
    ensure(
      id(deviceId) &&
        id(messageId) &&
        welcomeBytes instanceof Uint8Array &&
        welcomeBytes.length > 0,
    );
    slots.add(key("welcome-id", deviceId, messageId));
    slots.add(key("welcome-content", deviceId, await hash(welcomeBytes)));
  }
  const record = JSON.stringify({ actorId, evidence, importedAt: Date.now() });
  return store.transaction(tenantId, async (tx) => {
    let added = 0;
    for (const slot of slots)
      if ((await tx.get(slot)) === null) {
        await tx.put(slot, record);
        added++;
      }
    return added;
  });
}
