import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { AuthGate, getAssertion, PasskeyStepUp } from "../components/AuthGate";
import { PlugClient, PlugError, decode64 } from "../api/plugClient";
const actor = { id: "nikhil", authentication_plugin: "passkey" };
const challenge = {
  space_id: "work",
  credential_id: "AQ",
  target_digest: "a".repeat(64),
  nonce: "n",
  expires_at_ms: 123,
  incarnation: "i",
};
function credentials(c: PlugClient) {
  vi.spyOn(c, "challenge").mockResolvedValue({
    challenge,
    challenge_bytes_b64u: "AQI",
  });
  const get = vi
    .fn()
    .mockResolvedValue({
      response: {
        clientDataJSON: Uint8Array.of(1).buffer,
        authenticatorData: Uint8Array.of(2).buffer,
        signature: Uint8Array.of(3).buffer,
      },
    });
  vi.stubGlobal("navigator", { credentials: { get } });
  return get;
}
it("signs the exact base64url challenge bytes and requires user verification", async () => {
  const c = new PlugClient("work"),
    get = credentials(c);
  const assertion = await getAssertion(c, "AQ", {
    target_digest: challenge.target_digest,
  });
  expect(get.mock.calls[0][0].publicKey).toMatchObject({
    challenge: Uint8Array.of(1, 2),
    userVerification: "required",
    allowCredentials: [{ type: "public-key", id: Uint8Array.of(1) }],
  });
  expect(assertion).toEqual({
    challenge,
    client_data_json: "AQ",
    authenticator_data: "Ag",
    signature: "Aw",
  });
});
it("refuses a challenge for another digest before signing", async () => {
  const c = new PlugClient("work"),
    get = credentials(c);
  await expect(
    getAssertion(c, "AQ", { target_digest: "b".repeat(64) }),
  ).rejects.toThrow("another target");
  expect(get).not.toHaveBeenCalled();
});
it("signs in with verified passkey and requests an HttpOnly server session", async () => {
  const c = new PlugClient("work");
  vi.spyOn(c, "me").mockResolvedValue({ authenticated: false });
  credentials(c);
  vi.mocked(c.challenge).mockResolvedValue({
    challenge: { ...challenge, target_digest: "0".repeat(64) },
    challenge_bytes_b64u: "AQI",
  });
  const post = vi
    .fn()
    .mockResolvedValue(Response.json({ verified: true, actor }));
  vi.stubGlobal("fetch", post);
  render(
    <AuthGate client={c} offline={vi.fn()}>
      {(s) => <p>{s.actor!.id}</p>}
    </AuthGate>,
  );
  fireEvent.change(await screen.findByLabelText("Registered credential ID"), {
    target: { value: "AQ" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
  await screen.findByText("nikhil");
  expect(post.mock.calls[0][0]).toMatch(/auth\/webauthn\/verify$/);
  expect(JSON.parse(post.mock.calls[0][1].body).create_session).toBe(true);
});
it("sends the step-up proof on the attestation itself without consuming it via verify", async () => {
  const c = new PlugClient("work");
  credentials(c);
  const verify = vi.spyOn(c, "verify");
  const post = vi
    .fn()
    .mockResolvedValue(Response.json({ jsonrpc: "2.0", id: 1, result: {} }));
  vi.stubGlobal("fetch", post);
  const vote = {
    obligation_id: "id",
    expected_epoch: 2,
    outcome: "approve" as const,
  };
  const done = vi.fn();
  render(
    <PasskeyStepUp
      client={c}
      request={{
        title: "Approve release",
        target: { obligation_attest: vote },
        perform: (a) =>
          c.command("std.obligations", "obligation.attest", vote, a),
      }}
      done={done}
      close={vi.fn()}
    />,
  );
  fireEvent.change(screen.getByLabelText("Credential ID"), {
    target: { value: "AQ" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Verify with passkey" }));
  await waitFor(() => expect(done).toHaveBeenCalled());
  expect(c.challenge).toHaveBeenCalledWith("AQ", { obligation_attest: vote });
  expect(verify).not.toHaveBeenCalled();
  const h = post.mock.calls[0][1].headers;
  expect(
    JSON.parse(new TextDecoder().decode(decode64(h["X-Plug-WebAuthn"])))
      .challenge,
  ).toEqual(challenge);
});
it("accepts the loopback actor and keeps auth failures in live mode", async () => {
  const c = new PlugClient("work"),
    offline = vi.fn();
  vi.spyOn(c, "me")
    .mockRejectedValueOnce(new PlugError("Denied", "denied", 403))
    .mockResolvedValue({
      actor: {
        id: "loopback",
        authentication_plugin: "builtin.anonymous_loopback",
      },
    });
  render(
    <AuthGate client={c} offline={offline}>
      {(s) => <p>{s.actor!.id}</p>}
    </AuthGate>,
  );
  fireEvent.click(
    await screen.findByRole("button", { name: "Check loopback access" }),
  );
  await screen.findByText("loopback");
  expect(offline).not.toHaveBeenCalled();
});
it("returns an expired session to sign-in and handles expiry again after token login", async () => {
  const c = new PlugClient("work");
  vi.spyOn(c, "me").mockResolvedValue({ actor });
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
    if (url.endsWith("/auth/login/token") && JSON.parse(String(init.body)).token === "fresh")
      return Response.json({ actor });
    return Response.json({ message: "Invalid credential" }, { status: 401 });
  }));
  render(
    <AuthGate client={c} offline={vi.fn()}>
      {() => <button onClick={() => void c.rpc("space.meta", {}).catch(() => {})}>Load discussion</button>}
    </AuthGate>,
  );
  const expire = async () => {
    fireEvent.click(await screen.findByRole("button", { name: "Load discussion" }));
    await screen.findByRole("heading", { name: "Sign in to your space" });
    expect(screen.getByRole("status").textContent).toBe("Your session expired — sign in again to continue");
    expect(screen.queryByRole("alert")).toBeNull();
  };
  await expire();
  fireEvent.click(screen.getByText("Token / OIDC"));
  const login = (token: string) => {
    fireEvent.change(screen.getByLabelText("API token or OIDC JWT"), { target: { value: token } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
  };
  login("bad");
  expect((await screen.findByRole("alert")).textContent).toContain("Invalid credential");
  login("fresh");
  await expire();
});
