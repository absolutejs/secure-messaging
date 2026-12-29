// Static checks only. Never evaluate caller expressions or report option values.
const targets = [
  {
    name: "createSecureMessagingHealthChecks",
    from: "@absolutejs/secure-messaging/health",
    fields: {
      group: "string",
      windowMs: "number",
      failAfter: "number",
      graceMs: "number",
      outboxStaleAfterMs: "number",
      now: "function",
    },
  },
  {
    name: "createMessagingDirectory",
    from: "@absolutejs/secure-messaging",
    fields: { tenantId: "string", now: "function", synthetic: "boolean" },
  },
  {
    name: "createSecureMessagingClient",
    from: "@absolutejs/secure-messaging",
    fields: {
      idFactory: "function",
      enrollmentRevision: "number",
      syntheticDirectory: "boolean",
      now: "function",
    },
  },
];
function inspectSecureMessaging(review, { absent, unknown }) {
  const { call, errors, pending } = review;
  const target = targets.find(
    (entry) => entry.name === call.name && entry.from === call.from,
  );
  for (const [key, kind] of Object.entries(target.fields)) {
    const field = call.argumentField?.(0, key);
    if (!field || field.literal === absent) {
      continue;
    }
    const { literal: value, callback } = field;
    if (value === unknown && callback === unknown) {
      pending.add(key);
      continue;
    }
    const valid = Array.isArray(kind)
      ? kind.includes(value)
      : kind === "function"
        ? callback === true
        : typeof value === kind;
    if (!valid) {
      errors.add(
        "Set " +
          key +
          " to " +
          (Array.isArray(kind) ? "one of " + kind.join(", ") : "a " + kind),
      );
      continue;
    }
    if (["tenantId"].includes(key) && !(value.trim().length > 0))
      errors.add("Use nonblank text for " + key);
    if (
      ["windowMs", "failAfter"].includes(key) &&
      !(Number.isSafeInteger(value) && value > 0)
    )
      errors.add("Use a positive integer for " + key);
    if (
      ["graceMs"].includes(key) &&
      !(Number.isSafeInteger(value) && value >= 0)
    )
      errors.add("Use a nonnegative integer for " + key);
  }

  if (
    review.prod &&
    target.fields.synthetic &&
    call.literal("synthetic") === true
  )
    review.warnings.add(
      "Review synthetic secure-messaging wiring in production",
    );
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "secure-messaging diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspectSecureMessaging);
  },
};
