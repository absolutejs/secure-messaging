import { publicCredential } from "./directory";
import type {
  SecureMessagingClientOptions,
  SecureMessagingStore,
  SecureMessagingStoredConversation as Row,
} from "./types";
import { SecureMessagingProtocolError } from "./errors";
type Scope = { tenantId: string; deviceId: string; conversationId: string };
type Snapshot = {
  generation: string;
  revision: number;
  stateDigest: string;
  epoch: number;
  revoked: boolean;
};
type State = Snapshot & { claim?: string };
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
        prior: Snapshot | null;
        storedRevision: number;
        storedDigest: string;
      },
  ) => Promise<
    { actorId: string; allowed: true; workerStopped?: true } | undefined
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
  if (
    typeof authority?.verifyRejoin !== "function" ||
    typeof authority?.authorize !== "function" ||
    typeof authority.review !== "function"
  )
    fail("Conversation authority required");
  const local = new Map<string, Current>();
  const tenantId = options.deliveryGuard.tenantId,
    deviceId = options.deviceCredential.deviceId;
  const scope = (conversationId: string) => ({
    conversationId,
    tenantId,
    deviceId,
  });
  const keyFor = async (c: string) =>
    "life." +
    (await digest(
      new TextEncoder().encode(JSON.stringify(["conversation", c])),
    ));
  const owner = JSON.stringify([tenantId, deviceId]);
  const parse = (raw: string | null): State | null => {
    if (raw === null) return null;
    const s = JSON.parse(raw);
    if (
      s?.owner !== owner ||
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
      !(await store.changeDispatch(
        key,
        old,
        next,
        audit ? JSON.stringify(audit) : undefined,
      ))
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
    if ((await store.getDispatch(x.key)) !== x.raw)
      fail("Conversation claim lost");
  };
  const run = async <T>(
    c: string,
    fn: () => Promise<T>,
    mode: "normal" | "dispatch" | "join" = "normal",
  ) => {
    const key = await keyFor(c),
      old = await store.getDispatch(key),
      prior = parse(old);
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
      if (!x.uncertain) await change(key, raw, x.state);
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
      old = await store.getDispatch(key),
      prior = parse(old);
    const row = await store.loadConversation(c),
      storedDigest = await fingerprint(row);
    if (
      r.decision === "recover"
        ? !prior?.claim || prior.claim !== r.claim
        : !!prior?.claim
    )
      fail("Review the exact abandoned claim first");
    if (r.decision === "adopt" && (!row || prior?.revoked || prior?.revision))
      fail("Only untracked records can be adopted");
    if (
      r.decision === "recover" &&
      prior &&
      row &&
      row.revision < prior.revision
    )
      fail("Review cannot adopt a prior revision");
    const decision = await authority.review({
      ...r,
      ...scope(c),
      prior: structuredClone(prior),
      storedRevision: row?.revision ?? 0,
      storedDigest,
    });
    if (
      decision?.allowed !== true ||
      !id(decision.actorId) ||
      (r.decision === "recover" && decision.workerStopped !== true)
    )
      return fail("Review denied");
    const state: Snapshot = {
      generation: prior?.generation ?? crypto.randomUUID(),
      revision: row?.revision ?? 0,
      stateDigest: storedDigest,
      epoch: prior?.epoch ?? 0,
      revoked: r.decision === "revoke" || !!prior?.revoked || !row,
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
      const session = await options.provider.restoreConversation({
        sealedState: row.sealedState,
      });
      try {
        if (
          session.conversationId !== c ||
          session.securityMode !== options.policy.securityMode ||
          row.securityMode !== session.securityMode ||
          !(await session.members()).some(
            (m) => m.credential.deviceId === deviceId,
          )
        )
          fail("Reviewed session ownership mismatch");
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
    inspect: async (c: string) =>
      parse(await store.getDispatch(await keyFor(c))),
    async join(c: string, d: string) {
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
      if (x.state.revoked)
        x.state = { ...x.state, generation: crypto.randomUUID() };
    },
    async committed(row: Row, epoch: number) {
      const x = current(row.conversationId);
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
