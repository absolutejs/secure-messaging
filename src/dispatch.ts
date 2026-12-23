import type { createLifecycle } from "./lifecycle";
import type { DeliveryMessage, DeliveryService } from "@absolutejs/e2ee";
import {
  decodeSecureMessagingFrame,
  decodeSecureMessagingWelcomeFrame,
} from "./frame";
import {
  SecureMessagingConfigurationError,
  SecureMessagingProtocolError,
} from "./errors";
import type {
  SecureMessagingApplicationHandler,
  SecureMessagingApplicationMessage,
  SecureMessagingApplicationReply,
  SecureMessagingClientOptions,
  SecureMessagingOutboxEntry,
  SecureMessagingStore,
} from "./types";

export type MessagingDispatchState = {
  getDispatch: (queueId: string) => Promise<string | null>;
  changeDispatch: (
    queueId: string,
    expected: string | null,
    value: string,
    audit?: string,
  ) => Promise<boolean>;
};
type Scope = { tenantId: string; deviceId: string };
type Dispatch = Scope & {
  purpose?: string;
  securityEpoch?: number;
  senderDeviceId?: string;
  queueId: string;
  conversationId: string;
  messageId: string;
  recipientDeviceId?: string;
  kind: DeliveryMessage["kind"];
  expiresAt: number;
  digest: string;
};
export type MessagingReview = {
  queueId: string;
  reviewId: string;
  decision: "release" | "discard";
  reason: string;
  evidence: string;
};
export type MessagingDeliveryGuard = {
  tenantId: string;
  authorize: (input: Dispatch) => Promise<boolean>;
  review: (
    input: Dispatch & MessagingReview,
  ) => Promise<{ actorId: string; allowed: true } | undefined>;
};
type WriteScope = Scope & {
  senderId: string;
  conversationId: string;
  messageId: string;
  purpose: string;
  securityEpoch: number;
  expiresAt: number;
  digest: string;
};
export type MessagingReplyRecord = {
  binding: string;
  replies: readonly (Omit<SecureMessagingApplicationReply, "plaintext"> & {
    data: string;
    deadline: number;
  })[];
};
export type MessagingReplyLedger = {
  durable: true;
  protected: true;
  execute: (
    input: {
      name: string;
      fingerprint: string;
      approval: {
        tenant: string;
        account: string;
        authorizationId: string;
        businessKey: string;
        expiresAt: number;
      };
    },
    run: (key: string) => Promise<MessagingReplyRecord>,
  ) => Promise<MessagingReplyRecord>;
};
export type MessagingHandler =
  | { kind: "read-only"; handle: SecureMessagingApplicationHandler }
  | {
      kind: "write";
      handle: SecureMessagingApplicationHandler;
      ledger: MessagingReplyLedger;
      authorize: (
        scope: WriteScope,
      ) => Promise<{ authorizationId: string; expiresAt: number } | undefined>;
    };
const id = (v: unknown) =>
  typeof v === "string" &&
  v.trim().length > 0 &&
  v.length <= 512 &&
  !v.includes("\0");
const check = (v: unknown) => {
  if (!v)
    throw new SecureMessagingProtocolError("Messaging operation rejected.");
};
const hash = async (v: unknown) =>
  Array.from(
    new Uint8Array(
      await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(JSON.stringify(v)),
      ),
    ),
    (b) => b.toString(16).padStart(2, "0"),
  ).join("");
export function requireHandler(h: MessagingHandler) {
  if (
    typeof h?.handle !== "function" ||
    (h.kind !== "read-only" &&
      (h.kind !== "write" ||
        typeof h.authorize !== "function" ||
        h.ledger?.durable !== true ||
        h.ledger.protected !== true ||
        typeof h.ledger.execute !== "function"))
  )
    throw new SecureMessagingConfigurationError(
      "Classify the application handler and supply protected write authorization.",
    );
}
const encode = (v: Uint8Array) => {
  let s = "";
  for (let i = 0; i < v.length; i += 8192)
    s += String.fromCharCode(...v.subarray(i, i + 8192));
  return btoa(s);
};
export async function handleApplication(
  h: MessagingHandler,
  input: SecureMessagingApplicationMessage,
  scope: WriteScope,
  now: () => number,
  max: number,
  checkCurrent: () => Promise<void>,
) {
  try {
    requireHandler(h);
    const { handle } = h;
    const fresh = () =>
      check(Number.isSafeInteger(now()) && now() < scope.expiresAt);
    fresh();
    if (h.kind === "read-only") {
      await checkCurrent();
      fresh();
      return await handle(input);
    }
    const { authorize, ledger } = h;
    const fingerprint = await hash(["messaging.handler.v1", scope]);
    const businessKey = await hash([
      "messaging.handler.v1",
      scope.tenantId,
      scope.deviceId,
      scope.conversationId,
      scope.messageId,
    ]);
    const approve = async () => {
      const g = await authorize({ ...scope });
      fresh();
      if (
        !g ||
        !id(g.authorizationId) ||
        !Number.isSafeInteger(g.expiresAt) ||
        g.expiresAt <= now()
      )
        throw Error();
      return {
        authorizationId: g.authorizationId,
        expiresAt: Math.min(g.expiresAt, scope.expiresAt),
      };
    };
    const grant = await approve();
    const saved = await ledger.execute(
      {
        name: "messaging.handler",
        fingerprint,
        approval: {
          tenant: scope.tenantId,
          account: scope.deviceId,
          businessKey,
          ...grant,
        },
      },
      async () => {
        const current = await approve();
        check(
          current.authorizationId === grant.authorizationId &&
            current.expiresAt > now() &&
            grant.expiresAt > now(),
        );
        await checkCurrent();
        fresh();
        check(grant.expiresAt > now() && current.expiresAt > now());
        const answers = await handle(input);
        try {
          check(Array.isArray(answers) && answers.length <= 16);
          let size = 0;
          const replies = answers.map((r) => {
            check(
              id(r.id) &&
                id(r.purpose) &&
                r.plaintext instanceof Uint8Array &&
                r.plaintext.length <= max &&
                Number.isSafeInteger(r.ttlMs) &&
                r.ttlMs > 0,
            );
            size += r.plaintext.length;
            check(size <= 4194304);
            return {
              id: r.id,
              purpose: r.purpose,
              ttlMs: r.ttlMs,
              deadline: now() + r.ttlMs,
              ...(r.recipientDeviceId === undefined
                ? {}
                : { recipientDeviceId: r.recipientDeviceId }),
              data: encode(r.plaintext),
            };
          });
          return { binding: fingerprint, replies };
        } finally {
          if (Array.isArray(answers))
            for (const r of answers)
              if (r?.plaintext instanceof Uint8Array) r.plaintext.fill(0);
        }
      },
    );
    fresh();
    check(
      saved.binding === fingerprint &&
        Array.isArray(saved.replies) &&
        saved.replies.length <= 16,
    );
    let size = 0;
    return saved.replies.map(({ data, deadline, ...r }) => {
      size += data.length;
      check(
        typeof data === "string" &&
          size <= 5600000 &&
          Number.isSafeInteger(deadline) &&
          deadline > now(),
      );
      return {
        ...r,
        ttlMs: Math.min(r.ttlMs, deadline - now()),
        plaintext: Uint8Array.from(atob(data), (x) => x.charCodeAt(0)),
      };
    });
  } catch {
    throw new SecureMessagingProtocolError(
      "Application handling failed. Check durable delivery status before recovery.",
    );
  }
}
async function identity(message: DeliveryMessage) {
  const content = Array.from(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", Uint8Array.from(message.bytes)),
    ),
    (x) => x.toString(16).padStart(2, "0"),
  ).join("");
  return hash([
    message.conversationId,
    message.id,
    message.kind,
    message.recipientDeviceId ?? null,
    content,
  ]);
}
export const queuedId = async (message: DeliveryMessage, generation: string) =>
  "v3." + generation + "." + (await identity(message));
type Block =
  | "obsolete"
  | "expired"
  | "denied"
  | "invalid"
  | "checking"
  | "sending"
  | "interrupted";
export type MessagingBlock = {
  queueId: string;
  reviewId: string;
  reason: Block;
};
type State = {
  attempted?: boolean;
  phase: Block | "ready" | "done";
  token: string;
  at: number;
};
export function createDispatch(
  options: SecureMessagingClientOptions,
  store: SecureMessagingStore,
  delivery: DeliveryService,
  now: () => number,
  lifecycle: ReturnType<typeof createLifecycle>,
) {
  const guard = options.deliveryGuard;
  if (
    !id(guard?.tenantId) ||
    !id(options.deviceCredential.deviceId) ||
    typeof guard?.authorize !== "function" ||
    typeof guard.review !== "function" ||
    options.delivery.durableDeduplication !== true ||
    typeof store.getDispatch !== "function" ||
    typeof store.changeDispatch !== "function"
  )
    throw new SecureMessagingConfigurationError(
      "Durable delivery, a dispatch journal and live policy are required.",
    );
  const { tenantId, authorize, review } = guard;
  const deviceId = options.deviceCredential.deviceId;
  async function describe({ message: m, queueId }: SecureMessagingOutboxEntry) {
    const digest = await identity(m);
    let expiresAt = 0;
    let metadata: Partial<Dispatch> = {};
    try {
      check(
        /^v3\.[a-f0-9-]{36}\./.test(queueId) &&
          queueId.split(".").length === 3 &&
          queueId.endsWith("." + digest) &&
          m.bytes.length <= options.policy.maximumFrameBytes,
      );
      const f =
        m.kind === "welcome"
          ? decodeSecureMessagingWelcomeFrame(m.bytes)
          : decodeSecureMessagingFrame(m.bytes);
      check(
        f.kind === m.kind &&
          f.id === m.id &&
          f.expiresAt - f.createdAt <= options.policy.maximumTtlMs &&
          f.createdAt <= now() + options.policy.maximumFutureSkewMs,
      );
      check(
        f.kind === "welcome"
          ? f.conversationId === m.conversationId &&
              f.recipientDeviceId === m.recipientDeviceId
          : f.authenticatedContext.conversationId === m.conversationId,
      );
      if (f.kind !== "welcome")
        metadata = {
          purpose: f.authenticatedContext.purpose,
          securityEpoch: f.authenticatedContext.securityEpoch,
          senderDeviceId: f.authenticatedContext.senderId,
        };
      expiresAt = f.expiresAt;
    } catch {}
    return {
      queueId,
      digest,
      tenantId,
      deviceId,
      conversationId: m.conversationId,
      messageId: m.id,
      kind: m.kind,
      ...metadata,
      expiresAt,
      ...(m.recipientDeviceId === undefined
        ? {}
        : { recipientDeviceId: m.recipientDeviceId }),
    };
  }
  const change = async (
    key: string,
    old: string | null,
    phase: State["phase"],
    audit?: string,
  ) => {
    const at = now();
    check(Number.isSafeInteger(at));
    const next = JSON.stringify({
      phase,
      token: crypto.randomUUID(),
      at,
      attempted: phase === "sending" || read(old).attempted === true,
    });
    check((await store.changeDispatch(key, old, next, audit)) === true);
    return next;
  };
  const read = (s: string | null): State => {
    if (s === null) return { phase: "ready", token: "", at: 0 };
    const state = JSON.parse(s);
    check(
      id(state.token) &&
        Number.isSafeInteger(state.at) &&
        [
          "ready",
          "checking",
          "sending",
          "obsolete",
          "expired",
          "invalid",
          "denied",
          "done",
        ].includes(state.phase),
    );
    return state;
  };
  async function flush(limit = 100, only?: Set<string>) {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1000)
      throw new SecureMessagingConfigurationError(
        "Outbox flush limit must be between 1 and 1000.",
      );
    const entries = structuredClone(await store.listOutbox(limit));
    const delivered: string[] = [],
      blocked: MessagingBlock[] = [],
      stopped = new Set<string>();
    for (const e of entries) {
      const { queueId: key, message: m } = e;
      if (
        stopped.has(m.conversationId) ||
        (only && !only.has(m.conversationId))
      )
        continue;
      await lifecycle.run(
        m.conversationId,
        async () => {
          const ctx = await describe(e);
          let old = await store.getDispatch(key);
          let state = read(old);
          if (state.phase === "done") {
            await store.removeOutbox([key]);
            return;
          }
          const life = lifecycle.current(m.conversationId).state;
          const stale =
            life.revoked ||
            !life.revision ||
            key.split(".")[1] !== life.generation ||
            (m.kind === "application" && ctx.securityEpoch !== life.epoch);
          if (
            (state.phase === "denied" &&
              !state.attempted &&
              m.kind === "application" &&
              (stale || ctx.expiresAt <= now())) ||
            state.phase === "ready" ||
            (state.phase === "sending" && now() - state.at >= 60000)
          ) {
            old = await change(key, old, "checking");
            let reason: Block | undefined;
            if (!ctx.expiresAt) reason = "invalid";
            else if (stale) reason = "obsolete";
            else if (ctx.expiresAt <= now()) reason = "expired";
            else {
              try {
                if ((await authorize({ ...ctx })) !== true) reason = "denied";
                else await lifecycle.check(m.conversationId, "dispatch");
              } catch {
                reason = "denied";
              }
              if (ctx.expiresAt <= now()) reason = "expired";
            }
            if (
              (reason === "expired" || reason === "obsolete") &&
              m.kind === "application" &&
              !state.attempted
            ) {
              await change(
                key,
                old,
                "done",
                JSON.stringify({
                  action: "discard-never-sent",
                  reason,
                  at: now(),
                  queueId: key,
                }),
              );
              await store.removeOutbox([key]);
              return;
            }
            if (reason) old = await change(key, old, reason);
            else {
              old = await change(key, old, "sending");
              try {
                if ((await authorize({ ...ctx })) !== true) reason = "denied";
                else {
                  await lifecycle.check(m.conversationId, "dispatch");
                  const bound = await store.getDispatch("enrollment." + key);
                  if (!bound)
                    throw new SecureMessagingProtocolError(
                      "Missing enrollment binding",
                    );
                  await options.keyPackageDirectory.dispatch(
                    m.conversationId,
                    JSON.parse(bound),
                  );
                }
              } catch {
                reason = "denied";
              }
              if (reason) old = await change(key, old, reason);
              else if (ctx.expiresAt <= now() || !Number.isSafeInteger(now()))
                old = await change(key, old, "expired");
              else {
                try {
                  await delivery.send([structuredClone(m)]);
                } catch {
                  await change(key, old, "ready");
                  throw new SecureMessagingProtocolError(
                    "Delivery uncertain. The exact frame remains queued.",
                  );
                }
                await change(key, old, "done");
                await store.removeOutbox([key]);
                delivered.push(key);
                return;
              }
            }
            state = read(old);
          }
          stopped.add(m.conversationId);
          blocked.push({
            queueId: key,
            reviewId: state.token,
            reason:
              state.phase === "checking" && now() - state.at >= 60000
                ? "interrupted"
                : (state.phase as Block),
          });
        },
        "dispatch",
      );
    }
    return {
      delivered,
      blocked,
      hasMore: (await store.listOutbox(1)).length > 0,
    };
  }
  async function reviewOutbox(input: MessagingReview) {
    const r = structuredClone(input);
    check(
      id(r.queueId) &&
        id(r.reviewId) &&
        id(r.reason) &&
        id(r.evidence) &&
        (r.decision === "discard" || r.decision === "release"),
    );
    const e = structuredClone(
      (await store.listOutbox(1000)).find((x) => x.queueId === r.queueId),
    );
    if (!e) throw new SecureMessagingProtocolError("Missing queued message.");

    const ctx = await describe(e);
    const old = await store.getDispatch(r.queueId),
      state = read(old);
    check(
      !(state.phase === "obsolete" && r.decision === "release") &&
        state.token === r.reviewId &&
        (["obsolete", "invalid", "denied", "expired"].includes(state.phase) ||
          (state.phase === "checking" && now() - state.at >= 60000)),
    );
    const consent = await review({ ...r, ...ctx });
    check(consent?.allowed === true && id(consent.actorId));
    if (r.decision === "release")
      check(
        state.phase !== "expired" &&
          state.phase !== "invalid" &&
          ctx.expiresAt > now(),
      );
    await change(
      r.queueId,
      old,
      r.decision === "discard" ? "done" : "ready",
      JSON.stringify({
        actorId: consent!.actorId,
        reviewId: r.reviewId,
        decision: r.decision,
        reason: r.reason,
        evidence: r.evidence,
        at: now(),
      }),
    );
    if (r.decision === "discard") await store.removeOutbox([r.queueId]);
  }
  return {
    reviewOutbox,
    flush,
    async deliver(
      entries: readonly SecureMessagingOutboxEntry[],
    ): Promise<"delivered" | "queued"> {
      if (!entries.length) return "delivered";
      try {
        const r = await flush(
          1000,
          new Set(entries.map((x) => x.message.conversationId)),
        );
        return entries.every((x) => r.delivered.includes(x.queueId))
          ? "delivered"
          : "queued";
      } catch {
        return "queued";
      }
    },
  };
}
