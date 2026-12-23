import {
  createMessagingDirectory,
  createSyntheticEnrollmentStore,
} from "../src";
import { capture } from "./capture";
import type {
  AuthenticationService,
  DeliveryMessage,
  DeliveryService,
  RecoveryGrant,
  RecoveryRequest,
} from "@absolutejs/e2ee";
import {
  createMlsMessagingProvider,
  type MlsStateProtection,
} from "@absolutejs/e2ee-mls";
import {
  SECURE_TRANSFER_CONTRACT,
  SECURE_TRANSFER_REPLACEMENT_CONTRACT,
  SECURE_TRANSFER_REVOCATION_CONTRACT,
  decodeSecureTransferReplacement,
  encodeSecureTransferReplacement,
  hashSecureTransferDescriptor,
  type SecureTransferDescriptor,
  type SecureTransferReplacement,
} from "@absolutejs/secure-transfer";
import { expect, test } from "bun:test";
import {
  createSecureMessagingClient,
  type SecureMessagingOutboxEntry,
  type SecureMessagingStore,
  type SecureMessagingStoredConversation,
} from "../src";

const hex = (bytes: Uint8Array): string =>
  [...bytes].map((value) => value.toString(16).padStart(2, "0")).join("");

const createAuthenticationService = (): AuthenticationService => {
  const bindings = new Map<string, string>();
  let sequence = 0;
  return {
    issueDeviceCredential: async ({ deviceId, identityId, publicKey }) => {
      const bytes = new TextEncoder().encode(`credential-${sequence++}`);
      bindings.set(hex(bytes), hex(publicKey));
      return {
        bytes,
        deviceId,
        expiresAt: Date.now() + 60_000,
        identityId,
        issuedAt: Date.now(),
      };
    },
    sameIdentity: async (left, right) => left.identityId === right.identityId,
    validateDeviceCredential: async ({ credential, publicKey }) => ({
      identityId: credential.identityId,
      status:
        bindings.get(hex(credential.bytes)) === hex(publicKey)
          ? "valid"
          : "invalid",
    }),
  };
};

const createStateProtection = async (): Promise<MlsStateProtection> => {
  const key = await crypto.subtle.generateKey(
    { length: 256, name: "AES-GCM" },
    false,
    ["decrypt", "encrypt"],
  );
  return {
    open: async ({ sealedState }) =>
      new Uint8Array(
        await crypto.subtle.decrypt(
          { iv: sealedState.slice(0, 12), name: "AES-GCM" },
          key,
          sealedState.slice(12),
        ),
      ),
    seal: async ({ state }) => {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ciphertext = new Uint8Array(
        await crypto.subtle.encrypt(
          { iv, name: "AES-GCM" },
          key,
          Uint8Array.from(state),
        ),
      );
      const sealed = new Uint8Array(iv.length + ciphertext.length);
      sealed.set(iv);
      sealed.set(ciphertext, iv.length);
      return sealed;
    },
  };
};

const createStore = () => {
  const conversations = new Map<string, SecureMessagingStoredConversation>();
  const receipts = new Map<string, string>();
  const outbox = new Map<string, SecureMessagingOutboxEntry>();
  const journal = new Map<string, string>();
  const store: SecureMessagingStore = {
    getDispatch: async (key) => journal.get(key) ?? null,
    changeDispatch: async (key, expected, value) => {
      if ((journal.get(key) ?? null) !== expected) return false;
      journal.set(key, value);
      return true;
    },
    commit: async ({
      conversation,
      expectedRevision,
      inbound,
      outbox: next,
    }) => {
      const prior = conversations.get(conversation.conversationId);
      if (
        (expectedRevision === undefined && prior !== undefined) ||
        (expectedRevision !== undefined && prior?.revision !== expectedRevision)
      )
        return "state-conflict";
      if (inbound !== undefined) {
        const key = `${inbound.conversationId}:${inbound.messageId}`;
        const digest = receipts.get(key);
        if (digest !== undefined && digest !== inbound.digest)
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
      for (const entry of next ?? []) outbox.set(entry.queueId, entry);
      return "committed";
    },
    inspectInbound: async ({ conversationId, digest, messageId }) => {
      const prior = receipts.get(`${conversationId}:${messageId}`);
      return prior === undefined
        ? "new"
        : prior === digest
          ? "duplicate"
          : "conflict";
    },
    listOutbox: async (limit) => [...outbox.values()].slice(0, limit),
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
      for (const queueId of queueIds) outbox.delete(queueId);
    },
  };
  return { conversations, store };
};

for (const withdrawal of ["none", "claim", "commit"] as const)
  test(
    "durable MLS invitation and messaging with grant withdrawal at " +
      withdrawal,
    async () => {
      let grantCurrent = true;
      let checks = 0;
      const authenticationService = createAuthenticationService();
      const stateProtection = await createStateProtection();
      const providerOptions = {
        authenticationService,
        authorizeMembershipChange: () => true,
        stateProtection,
      };
      const aliceProvider = await createMlsMessagingProvider(providerOptions);
      const bobProvider = await createMlsMessagingProvider(providerOptions);
      const aliceCredential = await aliceProvider.createDeviceCredential({
        deviceId: "alice-phone",
        identityId: "alice",
      });
      const bobCredential = await bobProvider.createDeviceCredential({
        deviceId: "bob-laptop",
        identityId: "bob",
      });
      const directoryStore = createSyntheticEnrollmentStore();
      const enroll = async (credential: typeof aliceCredential) => {
        const directory = createMessagingDirectory({
          recovery: { independent: true, verifyContinuity: async () => true },
          tenantId: "test",
          actor: {
            identityId: credential.identityId,
            deviceId: credential.deviceId,
            revision: 1,
          },
          store: directoryStore,
          synthetic: true,
          authority: {
            authorize: async () => true,
            verifyEnrollment: async () => true,
            verifyPackage: async () => true,
            approve: async () => crypto.randomUUID(),
          },
        });
        await directory.enroll(credential, 1, "fixture");
        return directory;
      };
      const aliceDirectory = await enroll(aliceCredential),
        bobDirectory = await enroll(bobCredential);
      const queues = new Map<string, DeliveryMessage[]>();
      const delivery: DeliveryService = {
        acknowledge: async ({ deviceId }) => {
          queues.set(deviceId, []);
        },
        receive: async ({ deviceId }) => ({
          cursor: `cursor-${deviceId}`,
          messages: queues.get(deviceId) ?? [],
        }),
        send: async (messages) => {
          for (const message of messages) {
            if (message.recipientDeviceId === undefined)
              throw new Error(
                "Integration delivery requires an exact recipient.",
              );
            queues.set(message.recipientDeviceId, [
              ...(queues.get(message.recipientDeviceId) ?? []),
              message,
            ]);
          }
        },
      };
      const aliceStore = createStore();
      const bobStore = createStore();
      let id = 0;
      const common = {
        delivery: { ...delivery, durableDeduplication: true as const },
        lifecycle: {
          verifyRejoin: async () => false,
          authorize: async () => true,
          review: async () => undefined,
        },
        deliveryGuard: {
          tenantId: "test",
          authorize: async () => true,
          review: async () => ({ actorId: "tester", allowed: true as const }),
        },
        idFactory: () => `membership-${id++}`,
        enrollmentRevision: 1,
        syntheticDirectory: true as const,
        membershipPolicy: {
          authorize: () => true,
          reviewInvitation: () => "accept" as const,
        },
        policy: {
          authorize: () => true,
          maximumFrameBytes: 1_000_000,
          maximumFutureSkewMs: 300_000,
          maximumMessageBytes: 1_024,
          maximumTtlMs: 60_000,
          securityMode: "managed-recovery" as const,
        },
        recovery: {
          authorityId: "recovery.example",
          verify: async (input: {
            readonly grant: RecoveryGrant;
            readonly request: RecoveryRequest;
          }) =>
            ++checks > 0 &&
            (withdrawal !== "commit" || checks < 4) &&
            grantCurrent &&
            input.grant.requestId === input.request.id &&
            input.grant.bytes[0] === 42,
        },
      };
      const alice = createSecureMessagingClient({
        ...common,
        deviceCredential: aliceCredential,
        keyPackageDirectory: {
          ...aliceDirectory,
          claim: async (request) => {
            const claimed = await aliceDirectory.claim(request);
            if (request.action === "recover" && withdrawal === "claim")
              grantCurrent = false;
            return claimed;
          },
        },
        provider: aliceProvider,
        store: aliceStore.store,
      });
      const bob = createSecureMessagingClient({
        ...common,
        deviceCredential: bobCredential,
        keyPackageDirectory: bobDirectory,
        membershipPolicy: {
          authorize: () => true,
          reviewInvitation: () => "pending",
        },
        provider: bobProvider,
        store: bobStore.store,
      });

      await bob.publishKeyPackage(Date.now() + 30_000);
      await alice.createConversation("conversation-1");
      const invitation = await alice.invite({
        deviceId: "bob-laptop",
        enrollmentRevision: 1,
        conversationId: "conversation-1",
        identityId: "bob",
        ttlMs: 30_000,
      });
      expect(invitation.delivery).toBe("delivered");
      expect(invitation.epoch).toBe(1);
      const pending = await capture(bob);
      expect(pending.joined).toEqual([]);
      expect(pending.pendingInvitations).toEqual(["conversation-1"]);
      expect(bobStore.conversations.get("conversation-1")?.status).toBe(
        "pending-invitation",
      );
      await expect(
        bob.send({
          conversationId: "conversation-1",
          id: "premature-message",
          plaintext: Uint8Array.of(1),
          purpose: "chat.message",
          ttlMs: 30_000,
        }),
      ).rejects.toThrow("must be accepted");
      await bob.acceptInvitation("conversation-1");
      expect(bobStore.conversations.get("conversation-1")?.status).toBe(
        "active",
      );

      const update = await alice.selfUpdate("conversation-1", 30_000);
      expect(update.delivery).toBe("delivered");
      expect(update.epoch).toBe(2);
      expect((await capture(bob)).messages[0]?.kind).toBe("membership-change");

      await alice.send({
        conversationId: "conversation-1",
        id: "alice-message",
        plaintext: new TextEncoder().encode("hello Bob"),
        purpose: "chat.message",
        recipientDeviceId: "bob-laptop",
        ttlMs: 30_000,
      });
      const receivedByBob = await capture(bob);
      expect(receivedByBob.messages[0]?.kind).toBe("application");
      if (receivedByBob.messages[0]?.kind === "application")
        expect(
          new TextDecoder().decode(receivedByBob.messages[0].message.plaintext),
        ).toBe("hello Bob");

      await bob.closeConversation("conversation-1");
      const restoredBob = createSecureMessagingClient({
        ...common,
        deviceCredential: bobCredential,
        keyPackageDirectory: bobDirectory,
        provider: bobProvider,
        store: bobStore.store,
      });
      await restoredBob.loadConversation("conversation-1");
      await restoredBob.send({
        conversationId: "conversation-1",
        id: "bob-message",
        plaintext: new TextEncoder().encode("hello Alice"),
        purpose: "chat.message",
        recipientDeviceId: "alice-phone",
        ttlMs: 30_000,
      });
      const receivedByAlice = await capture(alice);
      expect(receivedByAlice.messages[0]?.kind).toBe("application");
      expect(aliceStore.conversations.get("conversation-1")?.revision).toBe(5);
      expect(bobStore.conversations.get("conversation-1")?.revision).toBe(5);

      const replacementProvider =
        await createMlsMessagingProvider(providerOptions);
      const replacementCredential =
        await replacementProvider.createDeviceCredential({
          deviceId: "bob-replacement",
          identityId: "bob",
        });
      const replacementStore = createStore();
      const replacementDirectory = await enroll(replacementCredential);
      const replacement = createSecureMessagingClient({
        ...common,
        deviceCredential: replacementCredential,
        keyPackageDirectory: replacementDirectory,
        provider: replacementProvider,
        store: replacementStore.store,
      });
      await replacement.publishKeyPackage(Date.now() + 30_000);
      const recoveryRequest = {
        conversationId: "conversation-1",
        expiresAt: Date.now() + 30_000,
        id: "recovery-request-1",
        issuedAt: Date.now(),
        lostDeviceIds: ["bob-laptop"],
        replacementCredential,
        securityMode: "managed-recovery" as const,
        subjectIdentityId: "bob",
      };
      await bobDirectory.revoke(bobDirectory.actor, "reported lost");
      await expect(bob.publishKeyPackage(Date.now() + 30000)).rejects.toThrow();
      await expect(
        alice.send({
          conversationId: "conversation-1",
          id: "paused",
          plaintext: Uint8Array.of(1),
          purpose: "chat.message",
          recipientDeviceId: "bob-laptop",
          ttlMs: 30000,
        }),
      ).rejects.toThrow();
      const before = await alice.inspectConversation("conversation-1");
      const call = alice.recoverMember({
        enrollmentRevision: 1,
        grant: {
          authorityId: "recovery.example",
          bytes: Uint8Array.of(42),
          expiresAt: recoveryRequest.expiresAt,
          issuedAt: recoveryRequest.issuedAt,
          requestId: recoveryRequest.id,
        },
        request: recoveryRequest,
        ttlMs: 30_000,
      });
      if (withdrawal !== "none") {
        await expect(call).rejects.toThrow("Recovery grant");
        expect(checks).toBeGreaterThan(1);
        expect(
          (await alice.inspectConversation("conversation-1"))?.revision,
        ).toBe(before?.revision);
        expect(queues.get("bob-replacement") ?? []).toHaveLength(0);
        return;
      }
      const recovery = await call;
      expect(recovery.delivery).toBe("delivered");
      expect(recovery.epoch).toBe(3);
      expect((await capture(replacement)).joined).toEqual(["conversation-1"]);
      const oldDescriptor: SecureTransferDescriptor = {
        attachmentId: "attachment-1",
        capability: {
          bytes: Uint8Array.of(1),
          protocol: "TEST-1",
          providerId: "test.crypto",
        },
        contract: SECURE_TRANSFER_CONTRACT,
        conversationId: "conversation-1",
        createdAt: Date.now() - 1_000,
        expiresAt: Date.now() + 30_000,
        plaintextBytes: 1,
        recordCount: 1,
        recordPlaintextBytes: 1,
        senderDeviceId: "alice-phone",
        storeId: "test.store",
        transferId: "old-transfer",
      };
      const replacementDescriptor: SecureTransferDescriptor = {
        ...oldDescriptor,
        capability: { ...oldDescriptor.capability, bytes: Uint8Array.of(2) },
        createdAt: Date.now(),
        transferId: "new-transfer",
      };
      const replacementPayload: SecureTransferReplacement = {
        contract: SECURE_TRANSFER_REPLACEMENT_CONTRACT,
        reason: "device-recovery",
        replacementDescriptor,
        securityEpoch: recovery.epoch,
        supersession: {
          contract: SECURE_TRANSFER_REVOCATION_CONTRACT,
          descriptorHash: await hashSecureTransferDescriptor(oldDescriptor),
          reason: "superseded",
          revokedAt: replacementDescriptor.createdAt,
          revokerDeviceId: "alice-phone",
          transferId: oldDescriptor.transferId,
        },
      };
      const replacementBytes =
        encodeSecureTransferReplacement(replacementPayload);
      await expect(
        alice.send({
          conversationId: "conversation-1",
          expectedSecurityEpoch: recovery.epoch,
          id: "post-removal-message",
          plaintext: replacementBytes,
          purpose: "secure-transfer.replacement",
          recipientDeviceId: "bob-laptop",
          ttlMs: 30_000,
        }),
      ).rejects.toThrow("current member");

      await alice.send({
        conversationId: "conversation-1",
        expectedSecurityEpoch: recovery.epoch,
        id: "replacement-message",
        plaintext: replacementBytes,
        purpose: "secure-transfer.replacement",
        recipientDeviceId: "bob-replacement",
        ttlMs: 30_000,
      });
      const recoveredMessage = await capture(replacement);
      expect(recoveredMessage.messages[0]?.kind).toBe("application");
      if (recoveredMessage.messages[0]?.kind === "application") {
        expect(
          recoveredMessage.messages[0].message.authenticatedContext
            .securityEpoch,
        ).toBe(recovery.epoch);
        expect(
          decodeSecureTransferReplacement(
            recoveredMessage.messages[0].message.plaintext,
            4_096,
            2_048,
          ),
        ).toEqual(replacementPayload);
      }

      await replacement.send({
        conversationId: "conversation-1",
        id: "before-revocation",
        recipientDeviceId: "alice-phone",
        purpose: "chat.message",
        plaintext: Uint8Array.of(2),
        ttlMs: 30000,
      });
      await replacementDirectory.revoke(replacementDirectory.actor, "revoked");
      let calls = 0;
      await expect(
        alice.receiveAndHandle({
          kind: "read-only",
          handle: () => {
            calls++;
            return [];
          },
        }),
      ).rejects.toThrow();
      expect(calls).toBe(0);
    },
  );
