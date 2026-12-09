import { useEffect, useState, type ReactNode } from "react";
import { Fingerprint, KeyRound, Cable } from "lucide-react";
import { PlugClient, PlugError, base64url, decode64 } from "../api/plugClient";
import type { Assertion, PresenceTarget, Session } from "../api/types";
import Modal from "./Modal";

export async function getAssertion(
  client: PlugClient,
  credentialId: string,
  target: PresenceTarget,
): Promise<Assertion> {
  if (!navigator.credentials?.get)
    throw new Error("This browser needs a secure origin and passkey support.");
  const { challenge, challenge_bytes_b64u } = await client.challenge(
    credentialId,
    target,
  );
  if (
    challenge.space_id !== client.space ||
    challenge.credential_id !== credentialId ||
    ("target_digest" in target &&
      target.target_digest !== challenge.target_digest)
  )
    throw new Error("Server returned a challenge for another target.");
  const credential = (await navigator.credentials.get({
    publicKey: {
      challenge: decode64(challenge_bytes_b64u),
      allowCredentials: [{ type: "public-key", id: decode64(credentialId) }],
      userVerification: "required",
      timeout: 60000,
    },
  })) as PublicKeyCredential | null;
  if (!credential) throw new Error("Passkey request cancelled.");
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    challenge,
    client_data_json: base64url(response.clientDataJSON),
    authenticator_data: base64url(response.authenticatorData),
    signature: base64url(response.signature),
  };
}
export type StepRequest = {
  title: string;
  target: PresenceTarget;
  perform: (assertion?: Assertion) => Promise<unknown>;
};
export function PasskeyStepUp({
  client,
  request,
  close,
  done,
}: {
  client: PlugClient;
  request: StepRequest;
  close: () => void;
  done: () => void;
}) {
  const [id, setId] = useState(""),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  return (
    <Modal
      title={request.title}
      close={() => {
        if (!busy) close();
      }}
    >
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          if (busy) return;
          setBusy(true);
          setError("");
          try {
            const assertion = client.demo
              ? undefined
              : await getAssertion(client, id.trim(), request.target);
            await request.perform(assertion);
            done();
          } catch (err) {
            setError(String(err));
          } finally {
            setBusy(false);
          }
        }}
      >
        <Fingerprint className="heroIcon" />
        <h3>
          {client.demo ? "Confirm preview action" : "Verify human presence"}
        </h3>
        <p className="muted">
          {client.demo
            ? "This action affects the local demo workspace."
            : "Use your registered passkey to authorize this action."}
        </p>
        {"target_digest" in request.target ? (
          <code className="digest">{request.target.target_digest}</code>
        ) : (
          <p>
            Epoch {request.target.obligation_attest.expected_epoch} ·{" "}
            {request.target.obligation_attest.outcome}
          </p>
        )}
        {!client.demo && (
          <label>
            Credential ID
            <input
              required
              value={id}
              onChange={(e) => setId(e.target.value)}
              placeholder="Registered base64url ID"
              autoComplete="off"
            />
          </label>
        )}
        {error && <p role="alert">{error}</p>}
        <button className="primary" disabled={busy}>
          {busy
            ? "Verifying…"
            : client.demo
              ? "Confirm preview"
              : "Verify with passkey"}
        </button>
      </form>
    </Modal>
  );
}
type Props = {
  client: PlugClient;
  spaces?: string[];
  switchSpace?: (id: string) => void;
  offline: () => void;
  children: (session: Session, logout: () => Promise<void>) => ReactNode;
};
export function AuthGate({
  client,
  offline,
  children,
  spaces,
  switchSpace,
}: Props) {
  const [session, setSession] = useState<Session | null>(null),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false),
    [tab, setTab] = useState("passkey"),
    [value, setValue] = useState("");
  useEffect(() => {
    let active = true;
    client
      .me()
      .then((s) => {
        if (active) setSession(s);
      })
      .catch((err) => {
        if (!active) return;
        if (
          !client.demo &&
          ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname) &&
          (err instanceof TypeError ||
            err?.name === "TimeoutError" ||
            (err instanceof PlugError &&
              err.code === "invalid_response" &&
              [200, 404].includes(err.status ?? 0)))
        ) {
          offline();
          return;
        }
        setSession({});
        if (!(err instanceof PlugError && [401, 403].includes(err.status ?? 0)))
          setError(String(err));
      });
    return () => {
      active = false;
    };
  }, [client, offline]);
  const signout = async () => {
    try {
      await client.logout();
      setValue("");
      setSession({});
    } catch (e) {
      setError(String(e));
    }
  };
  if (session && session.authenticated !== false && session.actor)
    return (
      <>
        {error && <div role="alert">{error}</div>}
        {children(session, signout)}
      </>
    );
  if (!session)
    return <div className="loading">Connecting to {client.space}…</div>;
  return (
    <main className="auth">
      <section>
        <div className="brand">
          <Cable /> Plug
        </div>
        <h1>Sign in to your space</h1>
        {spaces && spaces.length > 1 && switchSpace ? (
          <label>
            Space
            <select
              value={client.space}
              onChange={(e) => switchSpace(e.target.value)}
            >
              {spaces.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          </label>
        ) : (
          <p className="muted">{client.space}</p>
        )}
        {client.demo ? (
          <button
            className="primary"
            onClick={() => setSession(client.demo!.previewLogin())}
          >
            Enter demo workspace
          </button>
        ) : (
          <>
            <div className="segments">
              {["passkey", "token"].map((t) => (
                <button
                  key={t}
                  aria-pressed={tab === t}
                  onClick={() => {
                    setTab(t);
                    setValue("");
                    setError("");
                  }}
                >
                  {t === "passkey" ? <Fingerprint /> : <KeyRound />}
                  {t === "passkey" ? "Passkey" : "Token / OIDC"}
                </button>
              ))}
            </div>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                setBusy(true);
                setError("");
                try {
                  const result =
                    tab === "passkey"
                      ? await client.verify(
                          await getAssertion(client, value.trim(), {
                            target_digest: "0".repeat(64),
                          }),
                        )
                      : await client.login(value.trim());
                  setValue("");
                  setSession(result.actor ? result : await client.me());
                } catch (err) {
                  setError(String(err));
                } finally {
                  setBusy(false);
                }
              }}
            >
              <label>
                {tab === "passkey"
                  ? "Registered credential ID"
                  : "API token or OIDC JWT"}
                <input
                  type={tab === "token" ? "password" : "text"}
                  value={value}
                  onChange={(e) => setValue(e.target.value)}
                  required
                  autoComplete="off"
                />
              </label>
              <button className="primary" disabled={busy}>
                {busy ? "Signing in…" : "Sign in"}
              </button>
            </form>
            <button
              className="bare"
              onClick={async () => {
                try {
                  const s = await client.me();
                  setSession(s);
                  setError(
                    s.actor
                      ? ""
                      : "Loopback access is unavailable for this space.",
                  );
                } catch (e) {
                  setError(String(e));
                }
              }}
            >
              Check loopback access
            </button>
          </>
        )}
        {error && <p role="alert">{error}</p>}
      </section>
    </main>
  );
}
