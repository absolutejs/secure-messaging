// What secure messaging saw while the app ran, for the checks in
// `@absolutejs/secure-messaging/health`: calls to the delivery service, the
// store and the KeyPackage directory, and how each receive went.
//
// A send that fails is caught and left in the outbox, and one frame that can't
// be accepted stops every receive until it is dealt with, so without this log
// both would go unnoticed. The log is per process and lives on `globalThis`
// under a registered symbol, so every bundled entry point shares one log. Only
// call names and outcome kinds are kept: never a conversation, device,
// identity, message id or byte of a message.

export type MessagingHealthSeries =
  "delivery" | "directory" | "receive" | "store";

export type MessagingFailureKind =
  | "busy"
  | "configuration"
  | "conflict"
  | "credentials"
  | "down"
  | "error"
  | "full"
  | "invalid"
  | "permission"
  | "protocol"
  | "readonly"
  | "rejected"
  | "schema"
  | "timeout"
  | "uncertain";

export type MessagingHealthEvent = {
  at: number;
  key: string;
  kind: MessagingFailureKind | "success";
  ok: boolean;
};

export type MessagingHealthCounts = { failed: number; ok: number };

type MessagingHealthLog = {
  counts: Map<string, Map<number, MessagingHealthCounts>>;
  lastSuccess: Map<string, number>;
  series: Map<MessagingHealthSeries, MessagingHealthEvent[]>;
};

const MINUTE = 60_000;
const RETENTION_MS = 60 * MINUTE;
const MAX_EVENTS = 500;
const MAX_KEYS = 1_000;
const SUCCESS_SPACING_MS = 1_000;
const STATE = Symbol.for("@absolutejs/secure-messaging/health-log");

const isLog = (value: unknown): value is MessagingHealthLog =>
  value instanceof Object &&
  Reflect.get(value, "series") instanceof Map &&
  Reflect.get(value, "lastSuccess") instanceof Map;

const sharedLog = () => {
  const existing: unknown = Reflect.get(globalThis, STATE);
  if (isLog(existing)) return existing;
  const fresh: MessagingHealthLog = {
    counts: new Map(),
    lastSuccess: new Map(),
    series: new Map(),
  };
  Reflect.set(globalThis, STATE, fresh);
  return fresh;
};

const log = sharedLog();

const capped = <Key>(entries: {
  size: number;
  delete: (key: Key) => boolean;
  keys: () => Iterable<Key>;
}) => {
  for (const key of entries.keys()) {
    if (entries.size <= MAX_KEYS) return;
    entries.delete(key);
  }
};

const count = (
  name: string,
  added: Partial<MessagingHealthCounts>,
  when: number,
) => {
  let minutes = log.counts.get(name);
  if (!minutes) {
    minutes = new Map();
    log.counts.set(name, minutes);
    capped(log.counts);
  }
  const minute = Math.floor(when / MINUTE) * MINUTE;
  let counts = minutes.get(minute);
  if (!counts) {
    counts = { failed: 0, ok: 0 };
    minutes.set(minute, counts);
    for (const at of minutes.keys())
      if (at < when - RETENTION_MS) minutes.delete(at);
  }
  counts.failed += added.failed ?? 0;
  counts.ok += added.ok ?? 0;
};

const append = (series: MessagingHealthSeries, event: MessagingHealthEvent) => {
  const events = log.series.get(series) ?? [];
  events.push(event);
  if (events.length >= MAX_EVENTS * 2) events.splice(0, MAX_EVENTS);
  log.series.set(series, events);
};

/** Success events are spaced a second apart, but the first one after a failure
 *  is always kept: "in a row" must mean nothing worked in between. */
export const recordMessagingSuccess = (
  series: MessagingHealthSeries,
  key: string,
  when = Date.now(),
) => {
  const name = `${series}:${key}`;
  count(name, { ok: 1 }, when);
  const last = log.lastSuccess.get(name);
  if (last !== undefined && when - last < SUCCESS_SPACING_MS) return;
  log.lastSuccess.set(name, when);
  capped(log.lastSuccess);
  append(series, { at: when, key, kind: "success", ok: true });
};

export const recordMessagingProblem = (
  series: MessagingHealthSeries,
  key: string,
  kind: MessagingFailureKind,
  when = Date.now(),
) => {
  const name = `${series}:${key}`;
  count(name, { failed: 1 }, when);
  log.lastSuccess.delete(name);
  append(series, { at: when, key, kind, ok: false });
};

const read = (value: unknown, name: string): unknown =>
  value instanceof Object ? Reflect.get(value, name) : undefined;

const MAX_CAUSES = 5;
const causesOf = (error: unknown) => {
  const chain: unknown[] = [];
  for (
    let link = error;
    link instanceof Object &&
    chain.length < MAX_CAUSES &&
    !chain.includes(link);
    link = read(link, "cause")
  )
    chain.push(link);
  return chain;
};

const statusOf = (error: unknown) => {
  for (const name of ["status", "statusCode", "httpStatus"]) {
    const value = Number(read(error, name));
    if (Number.isInteger(value) && value >= 100 && value < 600) return value;
  }
  const nested = Number(read(read(error, "response"), "status"));
  return Number.isInteger(nested) ? nested : Number.NaN;
};

/* Postgres reports a five-character SQLSTATE: in `code` (node-postgres,
 * postgres.js) or `errno` (Bun's SQL). */
const sqlStateOf = (error: unknown) =>
  [read(error, "code"), read(error, "errno")].find(
    (value): value is string =>
      typeof value === "string" && /^[0-9A-Z]{5}$/u.test(value),
  );

const SQL_STATES: ReadonlyArray<[RegExp, MessagingFailureKind]> = [
  [/^28P01$|^28000$/u, "credentials"],
  [/^42P01$|^42703$|^42883$/u, "schema"],
  [/^42501$/u, "permission"],
  [/^25006$/u, "readonly"],
  [/^57014$/u, "timeout"],
  [/^53100$/u, "full"],
  [/^53/u, "busy"],
  [/^08|^57P0[123]$/u, "down"],
  [/^40001$|^40P01$/u, "conflict"],
];

const FAILURE_KINDS: ReadonlySet<string> = new Set<MessagingFailureKind>([
  "busy",
  "configuration",
  "conflict",
  "credentials",
  "down",
  "error",
  "full",
  "invalid",
  "permission",
  "protocol",
  "readonly",
  "rejected",
  "schema",
  "timeout",
  "uncertain",
]);

/** The property an adapter sets on an error (or its cause) to say what kind of
 *  failure it is, when only the adapter knows. */
export const MESSAGING_FAILURE = "messagingFailure";

/**
 * An error that says its kind, for an adapter to throw (or pass as `cause`).
 * Only the name and the kind are read; the message never reaches the log.
 */
export const messagingFailure = (
  kind: MessagingFailureKind,
  message = "Secure messaging failed",
  options: { cause?: unknown; name?: string } = {},
): Error & { messagingFailure: MessagingFailureKind } => {
  const error = new Error(
    message,
    options.cause === undefined ? undefined : { cause: options.cause },
  );
  if (options.name) error.name = options.name;
  return Object.assign(error, { messagingFailure: kind });
};

/* Redis answers with an error word first: NOAUTH, READONLY, OOM... */
const REDIS: ReadonlyArray<[RegExp, MessagingFailureKind]> = [
  [/^(?:NOAUTH|WRONGPASS)\b/u, "credentials"],
  [/^NOPERM\b/u, "permission"],
  [/^READONLY\b/u, "readonly"],
  [/^OOM\b/u, "full"],
  [/^(?:LOADING|BUSY|TRYAGAIN|MASTERDOWN|CLUSTERDOWN)\b/u, "busy"],
];

const kindOf = (error: unknown): MessagingFailureKind => {
  const hinted = read(error, MESSAGING_FAILURE);
  if (typeof hinted === "string" && FAILURE_KINDS.has(hinted))
    return hinted as MessagingFailureKind;
  const message = read(error, "message");
  const redis =
    typeof message === "string" &&
    REDIS.find(([pattern]) => pattern.test(message));
  if (redis) return redis[1];
  const state = sqlStateOf(error);
  const known = state && SQL_STATES.find(([pattern]) => pattern.test(state));
  if (known) return known[1];
  // The package's own errors say what went wrong by their class.
  const name = read(error, "name");
  if (name === "SecureMessagingProtocolError") return "protocol";
  if (name === "SecureMessagingDurabilityUncertainError") return "uncertain";
  if (name === "SecureMessagingConfigurationError") return "configuration";
  const text = [
    read(error, "name"),
    read(error, "code"),
    read(error, "errno"),
    read(error, "message"),
  ]
    .filter((part) => typeof part === "string")
    .join(" ");
  const status = statusOf(error);
  if (
    /TimeoutError|ETIMEDOUT|timed? ?out/iu.test(text) ||
    status === 408 ||
    status === 504
  )
    return "timeout";
  if (
    (status >= 500 && status < 600) ||
    /ECONNREFUSED|ECONNRESET|ENOTFOUND|EAI_AGAIN|EPIPE|fetch failed|unable to connect|Connection terminated|connection closed/iu.test(
      text,
    )
  )
    return "down";
  if (
    status === 401 ||
    status === 403 ||
    /unauthori[sz]ed|forbidden|invalid api key|password authentication failed/iu.test(
      text,
    )
  )
    return "credentials";
  if (status === 429) return "busy";
  if (status >= 400 && status < 500) return "rejected";
  return "error";
};

/** The first cause that says more than "it failed". */
/* What the package's own wrappers say: true, but the driver's error beneath
 * one says why (refused password, unreachable host). */
const WRAPPER_KINDS: ReadonlySet<MessagingFailureKind> = new Set([
  "configuration",
  "error",
  "uncertain",
]);

/** The most specific reason in the cause chain: a driver's refused password
 *  beneath "durability uncertain" is the one someone can act on. A rejected
 *  message (`protocol`) is about the message, so it stays. */
export const messagingFailureKind = (error: unknown): MessagingFailureKind => {
  const kinds = causesOf(error).map(kindOf);
  if (kinds[0] === "protocol") return "protocol";
  return (
    kinds.find((kind) => !WRAPPER_KINDS.has(kind)) ??
    kinds.find((kind) => kind !== "error") ??
    "error"
  );
};

export const recordMessagingFailure = (
  series: MessagingHealthSeries,
  key: string,
  error: unknown,
) => recordMessagingProblem(series, key, messagingFailureKind(error));

export const messagingCounts = (
  series: MessagingHealthSeries,
  key: string,
  since: number,
) => {
  const total: MessagingHealthCounts = { failed: 0, ok: 0 };
  for (const [minute, counts] of log.counts.get(`${series}:${key}`) ?? []) {
    if (minute + MINUTE <= since) continue;
    total.failed += counts.failed;
    total.ok += counts.ok;
  }
  return total;
};

export const messagingHealthEvents = (series: MessagingHealthSeries) => {
  const oldest = Date.now() - RETENTION_MS;
  return (log.series.get(series) ?? []).filter((event) => event.at >= oldest);
};

/** Forget everything recorded, for tests. */
export const clearMessagingHealthLog = () => {
  log.counts.clear();
  log.lastSuccess.clear();
  log.series.clear();
};

const isThenable = (value: unknown): value is PromiseLike<unknown> =>
  value instanceof Object && typeof Reflect.get(value, "then") === "function";

const WATCHED = Symbol.for("@absolutejs/secure-messaging/watched");

/**
 * Record every method call on a dependency in a series, keyed by the method.
 * Methods run on the object itself; wrapping twice records once.
 */
export const watchMessagingCalls = <Target extends object>(
  series: MessagingHealthSeries,
  target: Target,
): Target => {
  if (Reflect.get(target, WATCHED) === true) return target;
  /* The proxy stands on an empty object that inherits from the dependency,
   * not on the dependency itself: a frozen store's methods are
   * non-configurable, and a proxy must return those exactly as they are. */
  const stand: Target = Object.create(target);
  return new Proxy(stand, {
    get: (_stand, property) => {
      const object = target;
      if (property === WATCHED) return true;
      const value: unknown = Reflect.get(object, property, object);
      if (typeof value !== "function" || typeof property !== "string")
        return value;
      return (...args: unknown[]) => {
        let result: unknown;
        try {
          result = Reflect.apply(value, object, args);
        } catch (error) {
          recordMessagingFailure(series, property, error);
          throw error;
        }
        if (!isThenable(result)) return result;
        return Promise.resolve(result).then(
          (resolved) => {
            recordMessagingSuccess(series, property);
            return resolved;
          },
          (error: unknown) => {
            recordMessagingFailure(series, property, error);
            throw error;
          },
        );
      };
    },
  });
};
