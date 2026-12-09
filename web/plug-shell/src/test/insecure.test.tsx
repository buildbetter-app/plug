// @vitest-environment-options {"url": "http://10.0.0.5:7788/"}
import { render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { PasskeyStepUp } from "../components/AuthGate";
import { PlugClient } from "../api/plugClient";

beforeEach(() => {
  Object.defineProperty(window, "isSecureContext", { value: false, configurable: true });
});
afterEach(() => {
  Reflect.deleteProperty(window, "isSecureContext");
});

it("tells the person up front that passkey signing is blocked over plain HTTP", () => {
  const perform = vi.fn();
  render(
    <PasskeyStepUp
      client={new PlugClient("work")}
      request={{
        title: "Confirm your decision",
        target: {
          obligation_attest: { obligation_id: "o", expected_epoch: 3, outcome: "approve" },
        },
        outcome: "One-time XTRIM",
        details: [["Response", "Mitigation: One-time XTRIM"]],
        digest: "d".repeat(64),
        perform,
      }}
      close={vi.fn()}
      done={vi.fn()}
    />,
  );
  expect(screen.getByRole("alert").textContent).toMatch(/Passkeys need HTTPS.*10\.0\.0\.5:7788/);
  expect(screen.getByTestId("stepup-outcome").textContent).toBe("One-time XTRIM");
  expect(screen.getByText("Mitigation: One-time XTRIM")).toBeTruthy();
  expect(screen.getByText("d".repeat(64))).toBeTruthy();
  expect((screen.getByRole("button", { name: "Verify with passkey" }) as HTMLButtonElement).disabled).toBe(
    true,
  );
  expect((screen.getByLabelText("Credential ID") as HTMLInputElement).disabled).toBe(true);
  expect(perform).not.toHaveBeenCalled();
});
