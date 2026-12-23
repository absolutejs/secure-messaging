/**
 * `@absolutejs/secure-messaging/health` — the health checks of secure
 * messaging, for `@absolutejs/health`. Each check is described, so a status
 * page can import it. All of them are for the team.
 *
 *   const checker = createHealthChecker({
 *     checks: createSecureMessagingHealthChecks({ store }),
 *   });
 *
 * Nothing to wire: `createSecureMessagingClient` records each call to the
 * delivery service, the store and the KeyPackage directory, and each receive.
 * A send that fails waits in the outbox, and a frame that can't be accepted
 * stops every receive until it is dealt with; both show here. Given the store,
 * a fifth check watches the outbox. Messages name calls and outcome kinds
 * only: never a conversation, device, identity, message id or message.
 */
import type {
  CheckResult,
  HealthCheckDefinition,
  HealthDescription,
  HealthStatus,
} from "@absolutejs/health";
import type { SecureMessagingStore } from "./types";
import {
  messagingCounts,
  messagingHealthEvents,
  type MessagingFailureKind,
  type MessagingHealthEvent,
  type MessagingHealthSeries,
} from "./healthLog";

export {
  clearMessagingHealthLog,
  MESSAGING_FAILURE,
  messagingFailure,
  messagingFailureKind,
  recordMessagingFailure,
  recordMessagingProblem,
  recordMessagingSuccess,
  watchMessagingCalls,
  type MessagingFailureKind,
  type MessagingHealthEvent,
  type MessagingHealthSeries,
} from "./healthLog";

export type SecureMessagingHealthCheckName =
  | "messaging_delivery"
  | "messaging_inbox"
  | "messaging_store"
  | "messaging_directory"
  | "messaging_outbox";

export type SecureMessagingHealthOptions = {
  /** Suggested status page heading, for checks you make public. */
  group?: string;
  /** The window failures are counted over. Default 15 min. */
  windowMs?: number;
  /** Failures in a row, with no success between, that fail a check. Default 3. */
  failAfter?: number;
  /** After the checks are created, how long a failing check passes (with
   *  `observed.wouldBe`). Default 2 min. */
  graceMs?: number;
  /** The store, read for `messaging_outbox`. */
  store?: Pick<SecureMessagingStore, "listOutbox"> &
    Partial<Pick<SecureMessagingStore, "getDispatch">>;
  /** How long messages may wait in the outbox. Default 15 min. */
  outboxStaleAfterMs?: number;
  /** Leave out checks for parts the app doesn't use. */
  exclude?: readonly SecureMessagingHealthCheckName[];
  /** Per check: change its title, impact, audience, group or summary. */
  describe?: Partial<
    Record<SecureMessagingHealthCheckName, Partial<HealthDescription>>
  >;
  /** Clock, for tests. */
  now?: () => number;
};

const SOURCE = "@absolutejs/secure-messaging";
const MINUTE = 60_000;
const DEFAULT_WINDOW_MS = 15 * MINUTE;
const DEFAULT_GRACE_MS = 2 * MINUTE;
const DEFAULT_FAIL_AFTER = 3;
const DEFAULT_OUTBOX_STALE_MS = 15 * MINUTE;
/* Enough to say "more than" without reading a whole outbox. */
const OUTBOX_SAMPLE = 100;
/* Half of them failing is broken, even when others get through. */
const BROKEN_SHARE = 0.5;
const ATTEMPTS_TO_JUDGE = 5;

/* Refused credentials or missing tables stop everything until fixed. */
const LASTING: readonly MessagingHealthEvent["kind"][] = [
  "credentials",
  "schema",
];
const REASONS: Partial<Record<MessagingFailureKind, string>> = {
  busy: ": it is rate limiting or out of capacity",
  conflict: ": writes keep colliding",
  credentials: ": it refuses the app's credentials",
  down: ": it can't be reached",
  full: ": it is out of space",
  permission: ": it refuses the app's role",
  protocol:
    ": a message that can't be accepted (tampered, replayed, unauthorized or malformed) stops every receive until it is dealt with",
  readonly: ": it only accepts reads",
  rejected: ": it refuses the request",
  schema: ": its tables are missing or out of date (have the migrations run?)",
  timeout: ": it doesn't answer in time",
  uncertain:
    ": writes aren't confirmed, so state must be reloaded before retrying",
};

const verdict = (
  status: HealthStatus,
  message: string,
  observed?: Record<string, unknown>,
): CheckResult => ({ message, status, ...(observed && { observed }) });

const failuresInRow = (events: readonly MessagingHealthEvent[]) =>
  events.slice(events.findLastIndex((event) => event.ok) + 1);

const plural = (count: number, one: string, many: string) =>
  `${count} ${count === 1 ? one : many}`;
const times = (count: number) => plural(count, "time", "times");

const reason = (events: readonly MessagingHealthEvent[]) => {
  const [first] = events;
  return first &&
    first.kind !== "success" &&
    events.every((event) => event.kind === first.kind)
    ? (REASONS[first.kind] ?? "")
    : "";
};

const minutes = (ms: number) => `${Math.max(1, Math.round(ms / MINUTE))} min`;

export const createSecureMessagingHealthChecks = (
  options: SecureMessagingHealthOptions = {},
) => {
  const now = options.now ?? Date.now;
  const createdAt = now();
  const windowMs = options.windowMs ?? DEFAULT_WINDOW_MS;
  const failAfter = options.failAfter ?? DEFAULT_FAIL_AFTER;
  const graceMs = options.graceMs ?? DEFAULT_GRACE_MS;
  const excluded = new Set(options.exclude ?? []);
  const inWindow = `in the last ${Math.round(windowMs / MINUTE)} min`;

  const graced = (result: CheckResult): CheckResult =>
    result.status !== "pass" && now() - createdAt < graceMs
      ? verdict("pass", `Starting: ${result.message}`, {
          ...result.observed,
          wouldBe: result.status,
        })
      : result;

  const checks: HealthCheckDefinition[] = [];
  const add = (
    name: SecureMessagingHealthCheckName,
    description: Omit<HealthDescription, "impact"> &
      Partial<Pick<HealthDescription, "impact">>,
    check: () => CheckResult | Promise<CheckResult>,
  ) => {
    if (excluded.has(name)) return;
    const audience =
      options.describe?.[name]?.audience ?? description.audience ?? "team";
    checks.push({
      check: async () => graced(await check()),
      describe: {
        impact: "degraded",
        ...(options.group && audience === "public" && { group: options.group }),
        ...description,
        ...options.describe?.[name],
        audience,
        source: SOURCE,
      },
      kind: "readiness",
      name,
    });
  };

  /* Each part is judged by itself, so one that always fails can't hide behind
   * the others. */
  const judge = (
    series: MessagingHealthSeries,
    words: { failed: string; working: string },
    settings: { quiet?: MessagingFailureKind; share?: number } = {},
  ) => {
    const since = now() - windowMs;
    const tolerated = settings.share ?? 0;
    const events = messagingHealthEvents(series).filter(
      (event) => event.at >= since,
    );
    const byPart = Map.groupBy(events, (event) => event.key);
    const parts = [...byPart].map(([key, own]) => {
      const counts = messagingCounts(series, key, since);
      return {
        counts,
        failures: own.filter((event) => !event.ok),
        key,
        row: failuresInRow(own),
        share: counts.failed / Math.max(1, counts.failed + counts.ok),
      };
    });
    const worst = parts.toSorted((a, b) => b.row.length - a.row.length);
    const observed = {
      failing: parts
        .filter((part) => part.failures.length > 0)
        .map((part) => part.key),
      failures: parts.reduce((sum, part) => sum + part.counts.failed, 0),
      failuresInRow: worst[0]?.row.length ?? 0,
      successes: parts.reduce((sum, part) => sum + part.counts.ok, 0),
      windowMs,
    };
    const stays = worst.find(({ row }) => {
      const last = row.at(-1);
      return last !== undefined && LASTING.includes(last.kind);
    });
    if (stays)
      return verdict(
        "fail",
        `${words.failed}${reason(stays.row.slice(-1))}`,
        observed,
      );
    const [longest] = worst;
    if (longest && longest.row.length >= failAfter)
      return verdict(
        "fail",
        `${words.failed} ${times(longest.row.length)} in a row${reason(longest.row)}`,
        observed,
      );
    const message = (part: (typeof parts)[number]) =>
      `${words.failed} ${times(part.counts.failed)} ${inWindow}${reason(part.failures)}`;
    const broken = parts.find(
      ({ counts, share }) =>
        counts.failed + counts.ok >= ATTEMPTS_TO_JUDGE && share >= BROKEN_SHARE,
    );
    if (broken) return verdict("fail", message(broken), observed);
    // A quiet kind only counts in a row or as a broken share: anyone can
    // send one forged request.
    const some = parts.find(
      ({ failures, share }) =>
        failures.some((event) => event.kind !== settings.quiet) &&
        share >= tolerated,
    );
    if (some) return verdict("warn", message(some), observed);
    return verdict("pass", words.working, observed);
  };

  /* The outbox has no timestamps, so this remembers since when it has held
   * something: messages that keep waiting mean nothing is flushing it. */
  let waitingSince: number | null = null;
  const outbox = async (
    store: Pick<SecureMessagingStore, "listOutbox"> &
      Partial<Pick<SecureMessagingStore, "getDispatch">>,
  ): Promise<CheckResult> => {
    const staleMs = options.outboxStaleAfterMs ?? DEFAULT_OUTBOX_STALE_MS;
    const at = now();
    let queued: number;
    try {
      const sample = await store.listOutbox(OUTBOX_SAMPLE + 1);
      queued = sample.length;
      if (store.getDispatch) {
        const states = await Promise.all(
          sample.slice(0, 16).map((e) => store.getDispatch!(e.queueId)),
        );
        const blocked = states.filter((value) => {
          if (value === null) return false;
          const state = JSON.parse(value);
          return (
            ["obsolete", "expired", "denied", "invalid"].includes(
              state.phase,
            ) ||
            (state.phase === "checking" && at - state.at >= 60000)
          );
        }).length;
        if (blocked)
          return verdict("fail", "Queued delivery requires operator review", {
            blocked,
            queued,
          });
      }
    } catch {
      return verdict("warn", "The outbox couldn't be read", {
        readable: false,
      });
    }
    if (queued === 0) {
      waitingSince = null;
      return verdict("pass", "The outbox is empty", { queued: 0 });
    }
    waitingSince ??= at;
    const count =
      queued > OUTBOX_SAMPLE ? `More than ${OUTBOX_SAMPLE}` : String(queued);
    const observed = { queued, waitingFor: at - waitingSince };
    if (at - waitingSince < staleMs)
      return verdict("pass", `${count} queued, delivering`, observed);
    return verdict(
      "warn",
      `${count} ${queued === 1 ? "message has" : "messages have"} waited in the outbox for over ${minutes(staleMs)} (is the delivery service reachable, and is flushOutbox called?)`,
      observed,
    );
  };

  add(
    "messaging_delivery",
    {
      impact: "partial_outage",
      summary:
        "The delivery service fails, so sent messages wait in the outbox and new ones can't be fetched or acknowledged.",
      title: "Message delivery",
    },
    () =>
      judge("delivery", {
        failed: "Calling the delivery service failed",
        working: "The delivery service answers",
      }),
  );

  add(
    "messaging_inbox",
    {
      impact: "partial_outage",
      summary:
        "Receiving keeps failing. One message that can't be accepted (tampered, replayed or unauthorized) is refused rather than skipped, so it stops every receive until someone deals with it.",
      title: "Message inbox",
    },
    () =>
      judge("receive", {
        failed: "Receiving messages failed",
        working: "Messages are received",
      }),
  );

  add(
    "messaging_store",
    {
      impact: "partial_outage",
      summary:
        "The secure messaging store fails, so conversation state, the outbox and replay protection can't be saved. Missing tables fail at once.",
      title: "Secure messaging store",
    },
    () =>
      judge("store", {
        failed: "The secure messaging store failed",
        working: "The secure messaging store answers",
      }),
  );

  add(
    "messaging_directory",
    {
      summary:
        "The KeyPackage directory fails, so devices can't publish KeyPackages and people can't be invited or recovered.",
      title: "KeyPackage directory",
    },
    () =>
      judge("directory", {
        failed: "Calling the KeyPackage directory failed",
        working: "The KeyPackage directory answers",
      }),
  );

  const store = options.store;
  if (store)
    add(
      "messaging_outbox",
      {
        summary:
          "Messages keep waiting in the outbox: sends failed and nothing has delivered them since.",
        title: "Message outbox",
      },
      () => outbox(store),
    );

  return checks;
};
