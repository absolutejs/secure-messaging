import {
  createMessagingDirectory,
  createSyntheticEnrollmentStore,
} from "../src";
import {
  defineE2EEProviderManifest,
  type DeliveryMessage,
  type DeliveryService,
  type LocalDeviceCredential,
  type MessagingProvider,
  type MessagingSession,
} from "@absolutejs/e2ee";
import {
  SECURE_MESSAGING_FRAME_CONTRACT,
  createSecureMessagingClient,
  encodeSecureMessagingWelcomeFrame,
  type SecureMessagingInvitationDisposition,
  type SecureMessagingOutboxEntry,
  type SecureMessagingPolicyInput,
  type SecureMessagingStore,
  type SecureMessagingStoredConversation,
} from "../src";

export const credential: LocalDeviceCredential = {
  bytes: Uint8Array.of(1),
  deviceId: "alice-phone",
  identityId: "alice",
  issuedAt: 1,
  keyHandle: "fake-key",
};

export const createSurface = (
  invitationDisposition: SecureMessagingInvitationDisposition = "accept",
) => {
  let continuity = true,
    next = false,
    lostCommit = false;
  let device = true,
    permitJoin = false,
    stopped = false;
  const audit: string[] = [];
  let permission = true;
  let failAck = false;
  let currentTime = 1_000;
  let commitFailure = false;
  let queue: DeliveryMessage[] = [];
  let deliveryFailure = false;
  let directoryFailure = false;
  let storeFailure = false;
  const acknowledgements: string[] = [];
  const receipts = new Map<string, string>();
  const policyAuthorizations: Array<{
    input: SecureMessagingPolicyInput;
    processedMessages: number;
  }> = [];
  let processedMessages = 0;
  const conversations = new Map<string, SecureMessagingStoredConversation>();
  const pending = new Map<string, SecureMessagingOutboxEntry>();
  const sessions = new Map<string, MessagingSession>();

  let lost = false;
  const seen = new Map<string, string>();
  const delivery: DeliveryService = {
    acknowledge: async ({ cursor }) => {
      if (failAck) throw Error("ack");
      acknowledgements.push(cursor);
    },
    receive: async () => ({ cursor: "cursor-1", messages: queue }),
    send: async (messages) => {
      if (deliveryFailure) throw new Error("delivery unavailable");
      for (const m of messages) {
        const k = JSON.stringify([m.conversationId, m.id]),
          data = JSON.stringify(m);
        if (seen.has(k)) {
          if (seen.get(k) !== data) throw Error("conflict");
          continue;
        }
        seen.set(k, data);
        queue = [...queue, m];
      }
      if (lost) throw Error("lost");
    },
  };
  const directory = createMessagingDirectory({
    recovery: { independent: true, verifyContinuity: async () => continuity },
    tenantId: "test",
    actor: {
      deviceId: credential.deviceId,
      identityId: credential.identityId,
      revision: 1,
    },
    store: createSyntheticEnrollmentStore(),
    synthetic: true,
    now: () => currentTime,
    authority: {
      authorize: async () => true,
      verifyEnrollment: async () => true,
      verifyPackage: async () => true,
      approve: async () => crypto.randomUUID(),
    },
  });
  const enrolled = directory.enroll(credential, 1, "fixture");
  const keyPackageDirectory: typeof directory = {
    ...directory,
    check: async (...args) => {
      await enrolled;
      return directory.check(...args);
    },
    lookup: async (t) => {
      if (directoryFailure) throw new Error("connect ECONNREFUSED");
      return directory.lookup(t);
    },
  };
  const journal = new Map<string, string>();
  const store: SecureMessagingStore = {
    getDispatch: async (key) => journal.get(key) ?? null,
    changeDispatch: async (key, expected, value, record) => {
      if ((journal.get(key) ?? null) !== expected) return false;
      if (record) audit.push(record);
      journal.set(key, value);
      return true;
    },
    commit: async ({
      conversation,
      expectedRevision,
      inbound,
      outbox = [],
    }) => {
      if (commitFailure) return "state-conflict";
      const priorConversation = conversations.get(conversation.conversationId);
      if (
        (expectedRevision === undefined && priorConversation !== undefined) ||
        (expectedRevision !== undefined &&
          priorConversation?.revision !== expectedRevision)
      )
        return "state-conflict";
      if (inbound !== undefined) {
        const key = `${inbound.conversationId}:${inbound.messageId}`;
        const prior = receipts.get(key);
        if (prior !== undefined && prior !== inbound.digest)
          return "replay-conflict";
      }
      conversations.set(conversation.conversationId, {
        ...conversation,
        sealedState: conversation.sealedState.slice(),
      });
      if (inbound !== undefined)
        receipts.set(
          `${inbound.conversationId}:${inbound.messageId}`,
          inbound.digest,
        );
      for (const entry of outbox) pending.set(entry.queueId, entry);
      if (lostCommit) throw Error("lost commit acknowledgement");
      return "committed";
    },
    inspectInbound: async ({ conversationId, digest, messageId }) => {
      const key = `${conversationId}:${messageId}`;
      const prior = receipts.get(key);
      if (prior === digest) return "duplicate";
      if (prior !== undefined) return "conflict";
      return "new";
    },
    listOutbox: async (limit) => {
      if (storeFailure)
        throw Object.assign(new Error("terminating connection"), {
          code: "57P01",
        });
      return [...pending.values()].slice(0, limit);
    },
    loadConversation: async (conversationId) =>
      conversations.get(conversationId),
    recordInbound: async (receipt) => {
      const key = `${receipt.conversationId}:${receipt.messageId}`;
      const prior = receipts.get(key);
      if (prior === receipt.digest) return "duplicate";
      if (prior !== undefined) return "conflict";
      receipts.set(key, receipt.digest);
      return "recorded";
    },
    removeConversation: async (conversationId, expectedRevision) => {
      if (conversations.get(conversationId)?.revision !== expectedRevision)
        return false;
      conversations.delete(conversationId);
      return true;
    },
    removeOutbox: async (queueIds) => {
      for (const queueId of queueIds) pending.delete(queueId);
    },
  };
  const createSession = (conversationId: string): MessagingSession => {
    const session: MessagingSession = {
      conversationId,
      epoch: 0,
      securityMode: "strict-e2ee",
      addMembers: async () => ({ epoch: 0, handshake: [], welcomes: [] }),
      close: async () => undefined,
      members: async () => [{ credential, index: 0 }],
      process: async (message) => {
        processedMessages += 1;
        return {
          kind: "application",
          message: {
            authenticatedContext: message.authenticatedContext,
            plaintext: message.bytes.slice(1),
            senderCredential: credential.bytes,
          },
        };
      },
      protect: async (plaintext, authenticatedContext) => ({
        authenticatedContext,
        bytes: Uint8Array.from([42, ...plaintext]),
        protocol: "TEST-1.0",
      }),
      removeMembers: async () => ({ epoch: 0, handshake: [], welcomes: [] }),
      replaceMembers: async () => ({ epoch: 0, handshake: [], welcomes: [] }),
      selfUpdate: async () => ({ epoch: 0, handshake: [], welcomes: [] }),
    };
    sessions.set(conversationId, session);
    return session;
  };
  const provider: MessagingProvider = {
    manifest: defineE2EEProviderManifest({
      contract: 1,
      costModel: "free",
      description: "Test-only messaging provider.",
      id: "test.messaging",
      packageName: "@absolutejs/e2ee-test",
      protocols: ["TEST-1.0"],
      roles: ["messaging"],
      runtimes: ["bun"],
      security: {
        assurance: "experimental",
        forwardSecrecy: true,
        operatorCanDecrypt: false,
        postCompromiseSecurity: true,
        postQuantum: false,
        privateKeyProtection: "exportable",
        supportedModes: ["strict-e2ee"],
      },
      version: "0.0.0",
    }),
    createConversation: async ({ conversationId }) =>
      createSession(conversationId),
    createDeviceCredential: async () => credential,
    createKeyPackage: async () => {
      throw new Error("not used");
    },
    joinConversation: async ({ welcome }) =>
      createSession(new TextDecoder().decode(welcome)),
    restoreConversation: async ({ sealedState }) =>
      createSession(new TextDecoder().decode(sealedState)),
    sealConversationState: async (session) =>
      new TextEncoder().encode(session.conversationId),
  };
  const restart = () =>
    createSecureMessagingClient({
      delivery: { ...delivery, durableDeduplication: true as const },
      lifecycle: {
        verifyRejoin: async () => permitJoin,
        authorize: async () => device,
        review: async () => ({
          allowed: true as const,
          actorId: "operator",
          verifiedAdoption: true,
          ...(next ? { verifiedNextCommit: true as const } : {}),
          ...(stopped ? { workerStopped: true as const } : {}),
        }),
      },
      deliveryGuard: {
        tenantId: "test",
        authorize: async () => permission,
        review: async () => ({ actorId: "tester", allowed: true as const }),
      },
      deviceCredential: credential,
      keyPackageDirectory,
      enrollmentRevision: 1,
      syntheticDirectory: true,
      membershipPolicy: {
        authorize: () => true,
        reviewInvitation: () => invitationDisposition,
      },
      now: () => currentTime,
      policy: {
        authorize: (input) => {
          policyAuthorizations.push({ input, processedMessages });
          return true;
        },
        maximumFrameBytes: 4_096,
        maximumFutureSkewMs: 100,
        maximumMessageBytes: 256,
        maximumTtlMs: 1_000,
        securityMode: "strict-e2ee",
      },
      provider,
      store,
    });
  return {
    audit,
    loseCommit: (v: boolean) => (lostCommit = v),
    setNext: (v: boolean) => (next = v),
    setContinuity: (v: boolean) => (continuity = v),
    conversations,
    journal,
    setJoin: (v: boolean) => (permitJoin = v),
    setStopped: (v: boolean) => (stopped = v),
    setDevice: (v: boolean) => (device = v),
    setPermission: (allowed: boolean) => (permission = allowed),
    setAckFailure: (fail: boolean) => (failAck = fail),
    acknowledgements,
    client: restart(),
    restart,
    loseSendAck: (v: boolean) => (lost = v),
    getQueue: () => queue,
    pending,
    policyAuthorizations,
    setCommitFailure: (value: boolean) => {
      commitFailure = value;
    },
    setDeliveryFailure: (value: boolean) => {
      deliveryFailure = value;
    },
    setDirectoryFailure: (value: boolean) => {
      directoryFailure = value;
    },
    setStoreFailure: (value: boolean) => {
      storeFailure = value;
    },
    store,
    setNow: (value: number) => {
      currentTime = value;
    },
    setQueue: (value: DeliveryMessage[]) => {
      queue = value;
    },
  };
};
