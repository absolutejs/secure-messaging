import { publicCredential } from "./directory";
import type {
  SecureMessagingClientOptions,
  SecureMessagingStore,
  SecureMessagingStoredConversation as Row,
} from "./types";
import { SecureMessagingProtocolError } from "./errors";
type Scope = {
  identityId: string;
  enrollmentRevision: number;
  tenantId: string;
  deviceId: string;
  conversationId: string;
};
type Snapshot = {
  generation: string;
  revision: number;
  stateDigest: string;
  epoch: number;
  revoked: boolean;
};
type State = Snapshot & { claim?: string; candidate?: Snapshot };
export type ConversationReview = {
  conversationId: string;
  decision: "adopt" | "recover" | "revoke";
  reason: string;
  evidence: string;
  claim?: string;
};
export type ConversationAuthority = {
  verifyRejoin: (
    context: Scope & { generation: string; invitationDigest: string },
  ) => Promise<boolean>;

  authorize: (
    context: Scope &
      Snapshot & {
        action: "use" | "dispatch" | "handle" | "commit" | "join";
        invitationDigest?: string;
      },
  ) => Promise<boolean>;
  review: (
    context: Scope &
      ConversationReview & {
        prior: State | null;
        legacy: boolean;
        storedRevision: number;
        storedDigest: string;
      },
  ) => Promise<
    | {
        actorId: string;
        allowed: true;
        workerStopped?: true;
        verifiedNextCommit?: true;
        verifiedAdoption?: true;
      }
    | undefined
  >;
};
const fail = (why: string): never => {
  throw new SecureMessagingProtocolError(why);
};
const id = (s: unknown) =>
  typeof s === "string" && s.trim().length > 0 && s.length <= 512;
async function digest(bytes: Uint8Array) {
  return Array.from(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", Uint8Array.from(bytes)),
    ),
    (b) => b.toString(16).padStart(2, "0"),
  ).join("");
}
async function fingerprint(row?: Row) {
  if (!row) return "";
  return digest(
    new TextEncoder().encode(
      JSON.stringify([
        row.conversationId,
        row.revision,
        row.status,
        row.securityMode,
        await digest(row.sealedState),
      ]),
    ),
  );
}
type Current = {
  state: Snapshot;
  raw: string;
  uncertain: boolean;
  key: string;
  joining?: string;
};
export function createLifecycle(
  options: SecureMessagingClientOptions,
  store: SecureMessagingStore,
  invalidate: (c: string) => Promise<void>,
) {
  const { lifecycle: authority } = options;
  const continuity = options.keyPackageDirectory.continuity;
  if (
    !continuity ||
    typeof continuity.read !== "function" ||
    typeof continuity.change !== "function" ||
    typeof continuity.consumeInvitation !== "function"
  )
    fail("Independent continuity authority required");
  if (
    typeof authority?.verifyRejoin !== "function" ||
    typeof authority?.authorize !== "function" ||
    typeof authority.review !== "function"
  )
    fail("Conversation authority required");
  const local = new Map<string, Current>();
  const tenantId = options.deliveryGuard.tenantId,
    deviceId = options.deviceCredential.deviceId;
  const matchesDevice = (c: Parameters<typeof publicCredential>[0]) => {
    const expected = options.deviceCredential;
    return (
      c.identityId === expected.identityId &&
      c.deviceId === expected.deviceId &&
      c.issuedAt === expected.issuedAt &&
      c.expiresAt === expected.expiresAt &&
      c.bytes.length === expected.bytes.length &&
      c.bytes.every((b, i) => b === expected.bytes[i])
    );
  };
  const scope = (conversationId: string) => ({
    conversationId,
    identityId: options.deviceCredential.identityId,
    enrollmentRevision: options.enrollmentRevision,
    tenantId,
    deviceId,
  });
  const keyFor = async (c: string) =>
    "life." +
    (await digest(
      new TextEncoder().encode(JSON.stringify(["conversation", c])),
    ));
  const legacyOwner = JSON.stringify([tenantId, deviceId]);
  const owner = JSON.stringify([
    tenantId,
    deviceId,
    options.deviceCredential.identityId,
    options.enrollmentRevision,
  ]);
  const parse = (
    raw: string | null,
    legacy = false,
    retiring = false,
  ): State | null => {
    if (raw === null) return null;
    const s = JSON.parse(raw);
    if (
      (s?.owner !== (legacy ? legacyOwner : owner) && !retiring) ||
      !id(s?.generation) ||
      typeof s.revoked !== "boolean" ||
      !Number.isSafeInteger(s.epoch) ||
      s.epoch < 0 ||
      !Number.isSafeInteger(s.revision) ||
      s.revision < 0 ||
      typeof s.stateDigest !== "string" ||
      (s.claim !== undefined && !id(s.claim))
    )
      fail("Invalid conversation journal");
    delete s.owner;
    return s;
  };
  const change = async (
    key: string,
    old: string | null,
    state: State,
    audit?: unknown,
  ) => {
    const next = JSON.stringify({ ...state, owner });
    if (
      (await continuity.change(
        key,
        old,
        next,
        audit ? JSON.stringify(audit) : undefined,
      )) !== true
    )
      fail("Conversation claim changed; reload is required");
    return next;
  };
  const current = (c: string) =>
    local.get(c) ?? fail("Conversation claim required");
  const check = async (
    c: string,
    action: "use" | "commit" | "handle" | "dispatch" | "join" = "use",
  ) => {
    const x = current(c);
    if (
      x.state.revoked &&
      (!x.joining || (action !== "join" && action !== "commit"))
    )
      fail("Revoked conversation requires a fresh invitation");
    if (
      (await authority.authorize({
        ...scope(c),
        ...x.state,
        action,
        ...(x.joining ? { invitationDigest: x.joining } : {}),
      })) !== true
    )
      fail("Device authorization denied");
    await options.keyPackageDirectory.check(
      publicCredential(options.deviceCredential),
      c,
    );
    if ((await continuity.read(x.key)) !== x.raw)
      fail("Conversation claim lost");
  };
  const run = async <T>(
    c: string,
    fn: () => Promise<T>,
    mode: "normal" | "dispatch" | "join" = "normal",
  ) => {
    const key = await keyFor(c),
      old = await continuity.read(key),
      prior = parse(old);
    if (old === null && (await store.getDispatch(key)) !== null)
      fail("Offline migration of the legacy journal required");
    if (prior?.claim) fail("Conversation busy or awaiting reviewed recovery");
    const state = prior ?? {
      generation: crypto.randomUUID(),
      revision: 0,
      stateDigest: "",
      epoch: 0,
      revoked: false,
    };
    const raw = await change(key, old, {
      ...state,
      claim: crypto.randomUUID(),
    });
    const x: Current = { state, raw, uncertain: false, key };
    local.set(c, x);
    try {
      const stored = await store.loadConversation(c);
      if (
        state.stateDigest !== (await fingerprint(stored)) ||
        state.revision !== (stored?.revision ?? 0)
      ) {
        await invalidate(c);
        if (prior?.revision || prior?.revoked) x.uncertain = true;
        fail(
          prior?.revision || prior?.revoked
            ? "Conversation drift requires review"
            : "Offline adoption required",
        );
      }
      if (mode === "normal" || (mode === "join" && !state.revoked)) {
        try {
          await check(c);
        } catch (e) {
          await invalidate(c);
          throw e;
        }
      }
      return await fn();
    } finally {
      local.delete(c);
      if (!x.uncertain) await change(key, x.raw, x.state);
      else await invalidate(c);
    }
  };
  async function review(input: ConversationReview) {
    const r = structuredClone(input),
      c = r.conversationId;
    if (
      !id(r.reason) ||
      !id(r.evidence) ||
      !id(c) ||
      !["adopt", "recover", "revoke"].includes(r.decision)
    )
      fail("Invalid review");
    const key = await keyFor(c),
      old = await continuity.read(key),
      legacyRaw = old === null ? await store.getDispatch(key) : null,
      legacy = legacyRaw !== null,
      prior = parse(old ?? legacyRaw, legacy, r.decision === "revoke");
    const row = await store.loadConversation(c),
      storedDigest = await fingerprint(row);
    const held = !!prior?.claim;
    if (
      held
        ? r.claim !== prior?.claim || r.decision === "adopt"
        : r.decision === "recover" || r.claim !== undefined
    )
      fail("Review the exact abandoned claim first");
    if (legacy && r.decision === "recover")
      fail("Retire an abandoned legacy claim");
    if (
      r.decision === "adopt" &&
      (!row || prior?.revoked || (!legacy && !!prior?.revision))
    )
      fail("Only untracked records can be adopted");
    const next = r.decision === "recover" && !!prior?.candidate;
    const expected = next ? prior?.candidate : prior;
    if (
      row &&
      r.decision !== "revoke" &&
      (r.decision === "recover" || legacy)
    ) {
      if (
        !expected ||
        row.revision !== expected.revision ||
        storedDigest !== expected.stateDigest ||
        (next && row.revision !== prior!.revision + 1)
      )
        fail(
          "Conflicting conversation state requires revocation and a fresh invitation",
        );
    }
    const decision = await authority.review({
      ...r,
      ...scope(c),
      legacy,
      prior: structuredClone(prior),
      storedRevision: row?.revision ?? 0,
      storedDigest,
    });
    if (
      decision?.allowed !== true ||
      !id(decision.actorId) ||
      (held && decision.workerStopped !== true) ||
      (next && row && decision.verifiedNextCommit !== true) ||
      (r.decision === "adopt" && decision.verifiedAdoption !== true)
    )
      return fail("Review denied");
    const state: Snapshot = {
      generation: expected?.generation ?? crypto.randomUUID(),
      revision: row?.revision ?? 0,
      stateDigest: storedDigest,
      epoch: expected?.epoch ?? 0,
      revoked: r.decision === "revoke" || !!expected?.revoked || !row,
    };
    const audit = {
      action: r.decision,
      reason: r.reason,
      evidence: r.evidence,
      actor: decision.actorId,
      claim: r.claim,
      storedDigest,
      at: Date.now(),
    };
    const raw = await change(
      key,
      old,
      { ...state, claim: crypto.randomUUID() },
      audit,
    );
    await invalidate(c);
    if ((await fingerprint(await store.loadConversation(c))) !== storedDigest)
      fail("State changed during review");
    if (state.revoked) {
      if (row && !(await store.removeConversation(c, row.revision)))
        fail("Revocation needs review");
      state.revision = 0;
      state.stateDigest = "";
      state.epoch = 0;
    } else if (row) {
      await options.keyPackageDirectory.check(
        publicCredential(options.deviceCredential),
        c,
      );
      const session = await options.provider.restoreConversation({
        sealedState: row.sealedState,
      });
      try {
        if (
          session.conversationId !== c ||
          session.securityMode !== options.policy.securityMode ||
          row.securityMode !== session.securityMode ||
          !(await session.members()).some((m) => matchesDevice(m.credential))
        )
          fail("Reviewed session ownership mismatch");
        if (
          (legacy || r.decision === "recover") &&
          session.epoch !== state.epoch
        )
          fail("Reviewed epoch mismatch");
        state.epoch = session.epoch;
      } finally {
        await session.close();
      }
    }
    await change(key, raw, state);
  }
  async function retire(c: string) {
    const x = current(c);
    const tombstone = {
      generation: x.state.generation,
      revision: 0,
      stateDigest: "",
      epoch: 0,
      revoked: true,
    };
    x.uncertain = true;
    const fenced = await change(
      x.key,
      x.raw,
      { ...tombstone, claim: crypto.randomUUID() },
      { action: "membership-removed", at: Date.now() },
    );
    await invalidate(c);
    if (!(await store.removeConversation(c, x.state.revision)))
      fail("Removal requires review");
    await change(x.key, fenced, tombstone);
  }
  return {
    retire,
    run,
    check,
    current,
    review,
    inspect: async (c: string) => {
      const k = await keyFor(c);
      const anchored = await continuity.read(k);
      return anchored === null
        ? parse(await store.getDispatch(k), true)
        : parse(anchored, false, true);
    },
    async join(c: string, d: string, messageId: string, welcome: Uint8Array) {
      const x = current(c);
      if (
        x.state.revoked &&
        (await authority.verifyRejoin({
          ...scope(c),
          generation: x.state.generation,
          invitationDigest: d,
        })) !== true
      )
        fail("Fresh invitation required");
      x.joining = d;
      await check(c, "join");
      await continuity.consumeInvitation(
        c,
        messageId,
        d,
        await digest(welcome),
      );
      await check(c, "join");
      if (x.state.revoked)
        x.state = { ...x.state, generation: crypto.randomUUID() };
    },
    async prepare(row: Row, epoch: number) {
      const x = current(row.conversationId);
      const held = parse(x.raw);
      if (!held?.claim || row.revision !== held.revision + 1)
        return fail("Invalid commit sequence");
      const candidate: Snapshot = {
        generation: x.state.generation,
        epoch,
        revision: row.revision,
        stateDigest: await fingerprint(row),
        revoked: false,
      };
      x.raw = await change(x.key, x.raw, { ...held, candidate });
    },
    async committed(row: Row, epoch: number) {
      const x = current(row.conversationId);
      const prepared = parse(x.raw)?.candidate;
      if (
        !prepared ||
        prepared.epoch !== epoch ||
        prepared.stateDigest !== (await fingerprint(row))
      )
        fail("Commit evidence mismatch");
      x.state = {
        generation: x.state.generation,
        revision: row.revision,
        epoch,
        stateDigest: await fingerprint(row),
        revoked: false,
      };
      x.uncertain = false;
    },
  };
}
