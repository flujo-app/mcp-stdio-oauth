import { describe, expect, it } from "vitest";

import {
  assertStartConformance,
  assertStatusConformance,
  checkUrlPolicyConformance,
  findSensitiveProtocolValues,
} from "../../src/conformance/index.js";

describe("reusable conformance helpers", () => {
  it("ships a passing normative URL policy vector", () => {
    expect(checkUrlPolicyConformance()).toEqual([]);
  });

  it("validates status and correlated start results", () => {
    expect(assertStatusConformance({ authorizations: [] })).toEqual({
      authorizations: [],
    });
    expect(
      assertStartConformance(
        { authorizationId: "account", state: "ready" },
        "account",
      ),
    ).toMatchObject({ authorizationId: "account", state: "ready" });
    expect(() =>
      assertStartConformance(
        { authorizationId: "other", state: "ready" },
        "account",
      ),
    ).toThrow();
  });

  it("finds provider secrets accidentally placed in protocol frames", () => {
    expect(
      findSensitiveProtocolValues({
        result: {
          nested: [{ access_token: "must-not-transit" }],
        },
      }),
    ).toEqual([{ path: "result.nested[0].access_token", key: "access_token" }]);
    expect(
      findSensitiveProtocolValues({ authorizationId: "safe", state: "ready" }),
    ).toEqual([]);
  });
});
