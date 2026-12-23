# `@absolutejs/secure-messaging`

Provider-neutral secure conversation orchestration for AbsoluteJS. It composes a
`MessagingProvider`, untrusted `DeliveryService`, application policy, and durable
atomic state/outbox/replay store behind one API. Cryptography remains in interchangeable
`@absolutejs/e2ee-*` providers.

The confidentiality mode is mandatory and explicit. `strict-e2ee` means only
verified participant devices may decrypt. `managed-recovery` is a separate
conversation contract and requires a visibly identified recovery authority in
the surrounding application. This package never silently changes modes.

```ts
import { createSecureMessagingClient } from "@absolutejs/secure-messaging";

const messaging = createSecureMessagingClient({
  delivery: durableTransport,
  deliveryGuard: { tenantId, authorize: canSend, review: verifyOperator },
  deviceCredential,
  keyPackageDirectory,
  membershipPolicy: {
    authorize: ({ target }) => approvedIdentities.has(target.identityId),
    reviewInvitation: ({ members }) =>
      members.every(({ identityId }) => approvedIdentities.has(identityId))
        ? "accept"
        : "pending",
  },
  policy: {
    authorize: ({ direction, purpose, securityEpoch, senderDeviceId }) =>
      allowedPurposes.has(purpose) &&
      securityEpoch >= minimumEpoch &&
      (direction === "outbound" || trustedDevices.has(senderDeviceId)),
    maximumFrameBytes: 1_572_864,
    maximumFutureSkewMs: 300_000,
    maximumMessageBytes: 1_048_576,
    maximumTtlMs: 86_400_000,
    securityMode: "strict-e2ee",
  },
  provider,
  store,
});
```

For `managed-recovery`, also provide exactly one `recovery` verifier. A recovery
request is short-lived and binds the conversation, subject identity, replacement
device credential, and every lost device ID. After the configured authority and
local membership policy both approve it, `recoverMember()` adds the replacement
KeyPackage and removes the lost leaves in one MLS commit. Strict-E2EE clients
reject recovery-authority configuration.

Version `0.3.0` includes an explicit invitation inbox, durable MLS membership
maintenance. A cryptographically valid Welcome can be accepted immediately,
held as an inert `pending-invitation`, or durably rejected. Pending conversations
cannot send, invite, remove members, self-update, or process conversation traffic.
Member removal and self-update policy checks occur before MLS mutation, and the
resulting group state and retryable commit messages use one atomic store commit.
Managed state-loss recovery uses [RFC 9750's recovery-after-state-loss model](https://www.rfc-editor.org/rfc/rfc9750.html#section-6.6)
and never
hands serialized live group state to the recovery authority. Attachments, abuse
reports and federation live in separate packages and are not claimed by this
core package.

Version `0.4.0` adds `expectedSecurityEpoch` for sensitive application messages.
Use the epoch returned by `removeMembers()`, `recoverMember()`, or `selfUpdate()`
when sending an attachment replacement or another action that must occur in that
exact post-commit roster. The client checks the precondition before protecting or
persisting the message and returns the authenticated `securityEpoch` on success.
This follows [RFC 9420's epoch model](https://www.rfc-editor.org/rfc/rfc9420.html#section-3.1):
fresh Commit entropy is available only to members of the new epoch.
The real MLS integration suite sends a strict `@absolutejs/secure-transfer`
replacement in that epoch, verifies the replacement device can decode it, and
verifies the removed device cannot process the same application ciphertext.

Version `0.5.0` runs inbound application authorization only after the selected
E2EE provider has authenticated and processed the frame. The policy receives the
authenticated purpose and security epoch; for application messages,
`messageBytes` is the decrypted plaintext size. A rejection discards the
mutated in-memory session and requires a durable reload, so an unauthenticated
envelope cannot trigger authorization side effects.

The application handler runs after authentication and policy checks. The client atomically commits replies, inbound receipts and the new provider state. Write handlers use a separate protected execution ledger to recover a completed result if that commit fails.

Version `0.6.0` exports `SecureMessagingDurabilityUncertainError` for the
storage boundary where a mutation may have applied but its durability
acknowledgement was lost. Callers must resolve the authoritative store, reload
state, and retry only when the expected revision or effect is absent. The error
contains no conversation, message, queue, or provider data.

Version `0.6.1` adds `resolveSecureMessagingStoreCommit()`. After selecting the
authoritative store, pass it the intended conversation and expected revision.
It returns `applied` only when the complete stored conversation—including sealed
state—matches, `retry` only when the prior revision is still authoritative, and
`conflict` for every other state. Associated replay and outbox effects follow
the store's atomic commit contract.

## Security boundaries

- Delivery sees ciphertext and minimum routing metadata, never conversation keys.
- Unknown fields, malformed frames, metadata substitution, replay-ID conflicts,
  unauthorized messages, and processing errors fail closed without acknowledgement.
- Inbound `policy.authorize` may perform audit or approval effects because it is
  called only after cryptographic authentication. Treat delivery metadata and
  pre-decryption frame fields as untrusted everywhere else.
- `receiveAndHandle()` transfers ownership of its handler's reply buffers to the
  client and wipes them. Write handlers require durable grants. Review uncertain effects before allowing any replacement authorization.
- Exact duplicates and already-expired frames can be acknowledged without being
  processed.
- The store must atomically commit sealed provider state, its compare-and-set
  revision, an inbound replay receipt, and outbound queue entries. Splitting
  these writes can cause message loss, replay lockout, or MLS state divergence.
- `recordInbound` must durably preserve a rejected Welcome receipt without
  creating conversation state. `removeConversation` must compare-and-delete the
  exact revision while preserving replay receipts. These properties prevent a
  rejected invite from reappearing and prevent acceptance/rejection races.
- Invitation review receives identities verified by the selected E2EE provider,
  but applications should default unknown or unexpected groups to `pending` and
  require an authenticated, phishing-resistant approval ceremony before calling
  `acceptInvitation`.
- Removing a device prevents it from decrypting future epochs; it cannot erase
  plaintext or keys the device already possessed. Removed devices are not sent
  the removal commit.
- Recovery grants authorize membership replacement; they do not decrypt history.
  The authority verifier must authenticate the complete request, enforce its own
  approval ceremony, reject revoked/expired grants, and maintain an audit trail.
  Recovery cannot recover data that no surviving member or encrypted archive has.
- Outbox delivery is at-least-once. A crash after transport acceptance but before
  outbox removal can resend ciphertext; recipients handle the exact duplicate
  through the durable receipt committed with their new sealed state.
- A state conflict closes and removes the in-memory session. Reload durable state
  before any further operation.
- A `SecureMessagingDurabilityUncertainError` means success and failure are both
  possible. Never retry blindly: resolve the authoritative store and inspect the
  expected revision, replay receipt, or outbox effect first.
- Push notifications should carry only an opaque wake-up token.

See [SECURITY.md](./SECURITY.md) before production use.

## Health checks

`@absolutejs/secure-messaging/health` gives `@absolutejs/health` described checks, all for the team.

```ts
import { createHealthChecker } from "@absolutejs/health";
import { createSecureMessagingHealthChecks } from "@absolutejs/secure-messaging/health";

const checker = createHealthChecker({
  checks: createSecureMessagingHealthChecks({ store }),
});
```

Nothing to wire: `createSecureMessagingClient` records each call to the delivery service, the store and the KeyPackage directory, and each receive. A failed send is caught and waits in the outbox, and a message that can't be accepted stops every receive until it is dealt with; both show here instead of going unnoticed. Messages name calls and outcome kinds only, never a conversation, device, identity, message id or message.

| Check                 | Fails or warns when                                                                                                                                             |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `messaging_delivery`  | The delivery service fails. 3 in a row, or half of 5 or more, fails; refused credentials fail at once.                                                          |
| `messaging_inbox`     | Receiving keeps failing, such as one tampered, replayed or unauthorized message holding up every receive. Two receives at once (the app's mistake) don't count. |
| `messaging_store`     | The store fails. Missing tables fail at once.                                                                                                                   |
| `messaging_directory` | The KeyPackage directory fails, so nobody can be invited or recovered.                                                                                          |
| `messaging_outbox`    | With a `store`: messages have waited in the outbox for over `outboxStaleAfterMs` (15 min). It warns.                                                            |

Options: `windowMs` (15 min), `failAfter` (3), `graceMs` (2 min), `store`, `outboxStaleAfterMs`, `exclude`, `describe` and `group`. `@absolutejs/health` is an optional peer.

A failure is reported by the most specific reason in its cause chain. When a
store adapter wraps a refused password or an unreachable host as "durability
uncertain", the check says the password is refused, or that the host can't be
reached. A rejected message stays a rejected message. Postgres SQLSTATEs
(including 28P01 and 28000) and Redis error words (`NOAUTH`, `WRONGPASS`,
`READONLY`, `OOM`, `LOADING`, `BUSY`) are read. Adapters can say a kind
themselves with `messagingFailure(kind, message, { cause })`. That, along with
`watchMessagingCalls` and the `recordMessaging*` recorders, is exported from
`@absolutejs/secure-messaging/health`.

## License

Apache-2.0

## Migration to 0.8

Stop old writers. Inventory pending frames before upgrading. The old stores cannot establish ordering for equal timestamps. Reconcile those entries offline and quarantine leftovers. Keep original conversation states and replay receipts. Never reconstruct a new send from an uncertain frame. Use separate durable store and ledger scopes per tenant and device. Run the PostgreSQL dispatch migration or upgrade Redis ACLs and verify durable persistence before reopening. In-memory test doubles cannot provide these guarantees.

Use receiveAndHandle for every receive. The callback owns plaintext only while running. Plain receive was removed. Use a read-only handler only for repeatable work without external effects. A write requires a protected ledger and an independently verified, expiring authorization. Bind it to the tenant, receiving device, authenticated sender, conversation, message ID, purpose, epoch and digest. Recheck current permission at dispatch. Never derive authority from a sender-supplied field alone.

```ts
const client = createSecureMessagingClient({
  ...options,
  delivery: durableTransport,
  deliveryGuard: { tenantId, authorize: canSend, review: verifyOperator },
});
await client.receiveAndHandle({
  kind: "write",
  authorize: grantForAuthenticatedMessage,
  ledger: protectedReplyLedger,
  handle: submitAndReturnReplies,
});
```

Use createPostgresMessagingLedger from @absolutejs/secure-messaging-postgres/ledger or an equivalent durable implementation. A completed redelivery loads the original protected replies with their original deadlines. Keep callbacks and results private. After a crash, stop active workers and use the ledger's pending and resolve APIs with verified evidence. Confirm the exact MessagingReplyRecord or record verified no effect before granting fresh authority. Never automatically repeat the handler. Keep the application confirmation separate from the delivery cursor. Non-application results are returned as events.

Set durableDeduplication to true only when the transport durably binds a message ID within its authenticated tenant, sending device and conversation to exact recipient, kind and bytes. Identical submissions must be safe across process restarts. Reject conflicting content. Delivery guards must check current permission for every attempt, including retries. The transport must honor expiry at acceptance. A queued status requires a supervised flushOutbox loop.

Review flushOutbox().blocked. An expired, invalid or denied head stops its conversation. A checking attempt interrupted for at least 60 seconds needs review. An interrupted send may retry the identical frame after 60 seconds. Supply the exact queueId, reviewId, decision, reason and evidence to reviewOutbox. The host must verify the operator and return an allowed actor ID. Release requires fresh permission on the next send and cannot restore expired frames. Discard only after checking destination state. Discarded membership messages can require a fresh join. Keep dispatch tombstones and audit records through the replay horizon. Each scan inspects at most 1,000 entries, so resolve blocked heads promptly.

## Migration to 0.9

Pause all previous writers and back up conversation state, inbox receipts, outbox bytes and dispatch journals together. Reconcile pending v2 frames against transport receipts offline. Never relabel old work with a new queue ID. Use a store isolated per verified tenant and local device, with durable atomic changeDispatch and retained audits. Do not use volatile or evictable Redis. Only the client may mutate this namespace after cutover.

Supply lifecycle.authorize for live device and conversation access, lifecycle.verifyRejoin for an independently verified new invitation bound to the revoked generation and invitation digest, and lifecycle.review for privileged operator decisions. Check the current tenant and device on every callback. Never accept a client assertion of operator status. For adopted state verify ownership, the exact stored digest and revision, expected security mode, current membership and absence of newer state through an independent history. Review callbacks receive metadata only.

Use reviewConversation with conversationId, decision, reason and evidence. Use adopt only offline on verified legacy records. Snapshot registerConversation is removed. loadConversation requires a current journal. closeConversation only closes a local cache entry. Use revoke to remove durable state and retain the generation fence. Revoke host access immediately when a device is removed, then revoke each affected local conversation before allowing any new use. Inbound membership changes that remove the local device retire its session. A disconnected device needs the authoritative host revocation signal.

Each operation claims the conversation across clients. Claims never expire. If mutation status is ambiguous or a worker dies, inspectConversation returns the claim. Restrict inspection to trusted backend operators. Stop the former worker, drain outstanding store writes, compare state and receipts, and reconcile any external side effects through the protected ledger. Submit recover with that exact claim only after verification. Return allowed, actorId and workerStopped true from the review callback. Never unlock by editing the journal. Reopen clients after review.

Application sends require a current explicit recipient when targeted. Outbox IDs bind a generation. Obsolete or expired never-sent application frames are discarded with an audit record. Ambiguous attempts and membership changes stay ordered for review. Delivery authorization must still check the current destination. A transport acknowledgement cannot retract a previously accepted message.

## Migration to 0.10

Stop old writers. Reconcile every legacy package, pending invitation and outbox against trusted delivery records offline. Never promote old packages or rewrite queue IDs. Keep earlier migration checksums and dispatch journals. New frames require a durable enrollment binding. Back up the directory, claims and conversation stores together. Verify each active device independently before enrolling it at revision 1. Remove unverified members, and quarantine unverified conversation state until reviewed. Do not restore revoked devices from snapshots.

Use createMessagingDirectory on a trusted backend with tenantId, actor (identityId, deviceId, revision), store and authority. Use the PostgreSQL enrollment store or a durable transaction implementation providing serializable operations per tenant with rollback and no eviction. Never accept tenant or actor scope from an unverified client. Expose only authenticated, scoped client operations. Restrict enroll, revoke and inspect to privileged host routes. Use createSyntheticEnrollmentStore with synthetic true and client syntheticDirectory true only in isolated tests.

The host must implement these callbacks.

- authorize checks current host identity and permissions on each action. This callback can run repeatedly. On use with an approvalId, check the exact approval is still current, including grant expiry and revocation. Enforce delivery policy again at the transport boundary.
- verifyEnrollment verifies issuer binding, possession and current device ownership against independent evidence. Use opaque audit references for evidence.
- verifyPackage verifies the provider package and its exact public credential, protocol and expiry.
- approve issues a fresh, globally unique per-tenant authorization ID for the exact conversation, operation, caller, target, recovery request and package digest. Persist the approval before returning it.

Pass the resulting directory as keyPackageDirectory and the actor revision as enrollmentRevision. Supply deviceId and enrollmentRevision on invite, and enrollmentRevision for the replacement on recoverMember. Publish at most 16 pending packages per device, each at most 1 MiB. IDs and package bytes cannot be reused in a tenant. A claim consumes its package and approval permanently. Inspect by approval ID. A consumed or interrupted record can mean the worker died after the conversation committed. Reconcile the roster, journal and outbox before authorizing any new attempt. Never replay the package. A committed claim records local membership commit only.

Revoke the exact enrollment before recovery. To reuse a device ID, require new verified credentials, the same identity and the next revision. Revoke host access immediately, retire local sessions and require a fresh invitation. Applications pause while any member is revoked or expired. Remove affected members or complete reviewed recovery. Queued sends recheck their bound enrollments. Review blocked frames in order. A transport already in flight cannot be recalled.

## Secure Transfer 0.4

Use a shared transactional attachment ledger with live enrollment and conversation authorization. Keep the object and receipt namespace isolated per tenant. Restart unfinished 0.3 uploads under new IDs. Preserve protected completed receipts until expiry. Authenticate the current sender and epoch before activation. Only an authorized worker should run pending object cleanup.

## Secure Transfer 0.5

Finish the offline capacity review and reserve space for both generations before preparing an attachment replacement. Verify the membership epoch before delivery. Reconcile the active revision after an interruption. Only the transfer ledger can confirm cleanup and return capacity.

## Migration to 0.11

Stop all writers, including old workers and restore jobs. Place the enrollment store outside the conversation backup and restore domain. Use createPostgresEnrollmentStore on an independently operated database or implement EnrollmentStore with durable, atomic transactions serialized per tenant. Preserve all enrollment revisions, revocations, consumed packages and audit records. Supply recovery with independent set to true and a verifyContinuity callback to createMessagingDirectory. On every transaction verify the tenant and actor against a trusted external record of the active authority generation and its continuity. A constant approval is for isolated tests only. Fence writers during failover.

1. Reconcile historical invitations and recovery requests from independent evidence offline. Call importMessagingRecoveryHistory with tenantId, actorId, evidence, recoveryRequestIds and invitations containing deviceId, messageId and the original Welcome bytes. It adds permanent consumption records without replacing prior decisions. Never reuse a recovery ID, even after interrupted replacement.
2. Review each conversation offline through reviewConversation. Explicitly revoke retired or conflicting records and preserve tombstones. Return verifiedAdoption only after checking the exact active record and its membership against independent evidence. Legacy claims require retirement. Keep inspection and review restricted to authorized operators.
3. After a crash, stop the former worker and review its exact claim with workerStopped. Accept only the anchored state or the prepared next commit with independent proof and verifiedNextCommit. Revoke conflicting state and require a fresh verified join. Reconcile delivery and pending frames separately before resuming.
4. If the authority is lost or rolled back, deny verifyContinuity and isolate all writers until offline reconciliation against independent evidence is complete. A restored database cannot attest to its own freshness. If evidence is incomplete, retire the old authority and device identities, reject all prior grants and invitations, and require fresh enrollment and newly verified invitations in a clean scope. Never bootstrap trust from restored conversations.
