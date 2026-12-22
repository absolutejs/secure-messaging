import { describe, expect, test } from "bun:test";
import { messagingFailure, messagingFailureKind } from "../src/health";

const uncertain = (cause: unknown) =>
  Object.assign(new Error("durability uncertain", { cause }), {
    name: "SecureMessagingDurabilityUncertainError",
  });

describe("messaging failure kinds", () => {
  test("the driver's reason beneath a wrapper is the one reported", () => {
    expect(messagingFailureKind(uncertain({ code: "28P01" }))).toBe(
      "credentials",
    );
    expect(
      messagingFailureKind(uncertain(new Error("connect ECONNREFUSED"))),
    ).toBe("down");
    expect(messagingFailureKind(uncertain(new Error("boom")))).toBe(
      "uncertain",
    );
  });

  test("Redis error words and hints say their kind", () => {
    expect(
      messagingFailureKind(new Error("NOAUTH Authentication required.")),
    ).toBe("credentials");
    expect(
      messagingFailureKind(
        new Error("READONLY You can't write against a read only replica."),
      ),
    ).toBe("readonly");
    expect(messagingFailureKind(new Error("OOM command not allowed"))).toBe(
      "full",
    );
    expect(messagingFailureKind(messagingFailure("invalid"))).toBe("invalid");
  });

  test("a rejected message stays a protocol failure", () => {
    const error = Object.assign(
      new Error("tampered", { cause: { code: "08006" } }),
      { name: "SecureMessagingProtocolError" },
    );
    expect(messagingFailureKind(error)).toBe("protocol");
  });
});
