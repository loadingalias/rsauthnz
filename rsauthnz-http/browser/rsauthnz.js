/** Follow `recovery`. For "check", load the current state. Never repeat the request.
 * `status` is 0 without a response. `type` is the optional problem URI. */
export class Problem extends Error {
  constructor(recovery, status, type) {
    super(`rsauthnz: ${recovery} (${status})`);
    this.name = "Problem";
    this.recovery = recovery;
    this.status = status;
    this.type = type;
  }
}

/** WebAuthn capabilities, or an empty object without WebAuthn. */
export async function capabilities() {
  const credential = globalThis.PublicKeyCredential;
  if (!credential) return {};
  if (credential.getClientCapabilities) return credential.getClientCapabilities();
  return { conditionalGet: (await credential.isConditionalMediationAvailable?.()) === true };
}

/** Sign in with a passkey. Abort a conditional request with `signal` before explicit sign-in.
 * Unsupported conditional mediation or denied consent returns `null`. */
export async function signIn({
  options = "/sign-in/options",
  finish = "/sign-in/finish",
  conditional = false,
  signal,
  consent,
} = {}) {
  if (conditional && !(await capabilities()).conditionalGet) return null;
  for (;;) {
    const json = await post(options, {}, signal, "restart");
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(json);
    if (consent && !(await consent(publicKey))) return null;
    const request = { publicKey, signal };
    let ended;
    if (conditional) {
      // A conditional request has no timeout, and the challenge ends after `timeout` milliseconds.
      const end = new AbortController();
      ended = setTimeout(() => end.abort(), json.timeout || 300000);
      request.mediation = "conditional";
      request.signal = signal ? AbortSignal.any([signal, end.signal]) : end.signal;
    }
    let credential;
    try {
      credential = await navigator.credentials.get(request);
    } catch (error) {
      if (conditional && error.name === "AbortError" && !signal?.aborted) continue;
      throw error;
    } finally {
      clearTimeout(ended);
    }
    try {
      return await post(finish, credential.toJSON(), signal, "check");
    } catch (error) {
      // The server removed this passkey for good, so the provider forgets it.
      if (error.recovery === "forget") await signalDeleted({ rpId: publicKey.rpId, credentialId: credential.id });
      throw error;
    }
  }
}

/** Register a passkey. Unsupported conditional creation or denied consent returns `null`. */
export async function register({ options, finish, body = {}, conditional = false, signal, consent }) {
  if (conditional && !(await capabilities()).conditionalCreate) return null;
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(await post(options, body, signal, "restart"));
  if (consent && !(await consent(publicKey))) return null;
  const request = { publicKey, signal };
  if (conditional) request.mediation = "conditional";
  const credential = await navigator.credentials.create(request);
  return post(finish, credential.toJSON(), signal, "check");
}

/** Makes an account with the name `name` and its first passkey. Then sign in with it. */
export const signUp = (name, { signal, consent } = {}) =>
  register({ options: "/sign-up/options", finish: "/sign-up/finish", body: { name }, signal, consent });

/** Ends this session. */
export const signOut = () => change("/sign-out");

/** The account of this session, `{ rpId, userId, name, displayName }`, or `null`. */
export const session = () => read("/session");

/** The sessions of the account: `{ key, current, started }`, `started` in Unix seconds. */
export const sessions = async () => (await read("/sessions"))?.sessions ?? [];

/** Ends the session `key`. Another session than this one needs a recent sign-in (recovery `verify`). */
export const revoke = (key) => change("/sessions/revoke", { key });

/** Gives this session a new identifier. */
export const renew = () => change("/sessions/renew");

let refreshAt = Infinity;
let refreshing;
const refreshAssertion = () => refreshing ??= post("/sessions/assertion", {}, undefined, "restart")
  .finally(() => { refreshing = undefined; });

/** Runs an application request with its session assertion. Supply a function that creates a fresh request.
 * Only a 401 with recovery "refresh" permits one repeat. A lost response propagates to the caller. */
export async function asserted(send) {
  if (performance.now() >= refreshAt) await refreshAssertion();
  const response = await send();
  if (response.status !== 401) return response;
  const problem = await response.clone().json().catch(() => ({}));
  if (problem.recovery !== "refresh") return response;
  await refreshAssertion();
  return send();
}

/** The account page, or `null` without a session. */
export const account = () => read("/account");

// The provider returns to the callback of this site. A link or an unlink needs a recent sign-in.
const startProvider = async (path, body) => location.assign((await change(path, body)).address);
/** @returns {Promise<"browser-unsupported" | "provider-unsupported" | "fedcm">} */
export async function providerSignIn(issuer) {
  const redirect = async () => {
    await startProvider("/provider/sign-in", { issuer });
    return "browser-unsupported";
  };
  if (!globalThis.IdentityCredential || !navigator.credentials?.get) return redirect();
  const provider = await change("/provider/fedcm/options", { issuer });
  if (provider.address) {
    location.assign(provider.address);
    return "provider-unsupported";
  }
  let credential;
  try {
    credential = await navigator.credentials.get({ identity: { mode: "active", providers: [provider] } });
  } catch (error) {
    if (error.name === "NotSupportedError") return redirect();
    throw error;
  }
  if (typeof credential?.token !== "string" || !credential.token) throw new Problem("refuse", 0);
  const response = await fetch("/provider/fedcm/finish", {
    method: "POST", credentials: "same-origin", redirect: "error",
    headers: { "Content-Type": "application/jwt" }, body: credential.token,
  }).catch(() => { throw new Problem("check", 0); });
  await answer(response);
  location.replace("/");
  return "fedcm";
}
export const providerSignUp = (issuer, name) => startProvider("/provider/sign-up", { issuer, name });
export const linkProvider = (issuer) => startProvider("/provider/link", { issuer });
export const providerLinks = async () => (await read("/provider/links"))?.links ?? [];
export const unlinkProvider = ({ issuer, subject }) => change("/provider/unlink", { issuer, subject });

/** Adds a passkey to the account. It needs a recent sign-in (recovery `verify`). */
export const addPasskey = ({ signal, consent } = {}) =>
  register({ options: "/passkeys/add/options", finish: "/passkeys/add/finish", signal, consent });

/** Gives the passkey `id` the name `name`, in NFC: the server refuses another form. */
export const renamePasskey = (id, name) => change("/passkeys/rename", { id, name: name.normalize("NFC") });

/** Removes the passkey `id`, and the provider forgets it. It needs a recent sign-in. */
export async function removePasskey(id) {
  const { rpId } = await change("/passkeys/remove", { id });
  await signalDeleted({ rpId, credentialId: id });
}

/** Gives the account the name `name` and the display name `displayName`, in NFC, and the provider shows them. A new name
 * needs a recent sign-in. */
export const renameAccount = async (name, displayName) =>
  signalRenamed(await change("/account/rename", { name, displayName: displayName.normalize("NFC") }));

/** An invitation of a new account with the name `name`: a value for its recipient. */
export const invite = async (name) => (await change("/invitations", { name })).invitation;

/** Makes the account of the invitation `invitation` and its first passkey. Then sign in with it. */
export const activate = (invitation, { signal, consent } = {}) =>
  register({ options: "/invitation/options", finish: "/invitation/finish", body: { invitation }, signal, consent });

/** A new recovery code of the account, which ends the earlier one. Show it once. It needs a recent sign-in. */
export const recoveryCode = async () => (await change("/recovery-code")).code;

/** The CLI of the user code `code`, for the review of the person: `{ name, account, accountId, fingerprint, loopback,
 * approved }`. */
export const cliRequest = (code) => change("/cli/request", { code });

/** Approves the CLI of the user code `code` for the account `accountId` of the review. It gives `{ redirect }` for a
 * CLI that listens on this computer: send the browser there. It needs a recent sign-in. */
export const cliApprove = (code, accountId) => change("/cli/approve", { code, accountId });

/** The agent of the user code `code`, for the review of the person: `{ agent, workload, name, fingerprint, route,
 * loopback, approved, created, ends, account, accountId }`. Show the verified `workload` `{ issuer, subject }` first,
 * and the `name` as the claim of the agent. */
export const agentRequest = (code) => change("/agents/request", { code });

/** Approves the agent of the user code `code` for the account `accountId` of the review. It gives `{ redirect }` to the
 * listener of the agent: send the browser there. It needs a recent sign-in. */
export const agentApprove = (code, accountId) => change("/agents/approve", { code, accountId });

/** Declines the agent of the user code `code`: its request ends. */
export const agentDecline = (code) => change("/agents/decline", { code });

/** A new pairing code, which the person copies into their own agent. Show it once. It needs a recent sign-in. */
export const pairingCode = async () => (await change("/agents/offer")).code;

/** Ends the agent `agent` and each of its grants. */
export const revokeAgent = (agent) => change("/agents/revoke", { agent });

/** The agents of the account: `{ agent, name, route, created, grant }`, with `grant` `{ permissions, deadline,
 * issued, lastUse, spent }`, or null for an agent with no access. Each time is in Unix seconds. */
export const agents = async () => (await read("/agents"))?.agents ?? [];

/** Grants the agent `agent` the `permissions` `[{ resource, action, approval, budget }]` until the Date `deadline`.
 * It needs a recent sign-in. */
export const grant = (agent, permissions, deadline) =>
  change("/grants", { agent, permissions, deadline: seconds(deadline) });

/** Ends the grant of the agent `agent`. */
export const revokeGrant = (agent) => change("/grants/revoke", { agent });

/** The OAuth request of this consent page: `{ client, resource, requested }`. A request that is not valid sends the
 * browser back to its client. */
export async function authorization(query = location.search) {
  const answer = await change("/oauth/authorization", { query });
  if (answer.redirect) location.assign(answer.redirect);
  return answer;
}

/** Approves the OAuth request of this page with the `permissions` that the person chose until the Date `deadline`,
 * and sends the browser to the client. It needs a recent sign-in. */
export const approveClient = async (permissions, deadline, query = location.search) =>
  location.assign((await change("/oauth/approve", { query, permissions, deadline: seconds(deadline) })).redirect);

/** Declines the OAuth request of this page, and sends the browser to the client. */
export const denyClient = async (query = location.search) =>
  location.assign((await change("/oauth/deny", { query })).redirect);

const seconds = (date) => Math.floor(date.getTime() / 1000);

/** The pending operation approval `instance` (from `?instance=` of this page) for its owner: `{ instance, agent,
 * audience, action, resource, operation, expires, options }`. Render each field of `operation` with its label, as
 * text, before the approval. */
export const approvalReview = (instance = new URLSearchParams(location.search).get("instance")) =>
  post("/approvals/review", { instance }, undefined, "restart");

/** Approves the operation of `review`, the answer of `approvalReview`, with a passkey and user verification. */
export async function approvalApprove(review, { signal } = {}) {
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(review.options);
  const credential = await navigator.credentials.get({ publicKey, signal });
  return change(`/approvals/approve?instance=${review.instance}`, credential.toJSON(), { signal });
}

/** Denies the operation of `review`, the answer of `approvalReview`. The agent gets no approval, and each new request
 * of the agent refuses until the end of its cool-down. */
export const approvalDeny = (review, { signal } = {}) =>
  change("/approvals/deny", { instance: review.instance }, { signal });

/** Recovers the account `name` with its recovery code `code` and a new passkey, and signs in. Each other passkey and
 * session of the account ends, and the code too: give the person a new one. */
export const recover = (name, code, { signal, consent } = {}) =>
  register({ options: "/recover/options", finish: "/recover/finish", body: { name, code }, signal, consent });

/** A JSON state change with no ceremony: a `POST` of `body` to `path`. It gives the JSON of the response, or throws a
 * `Problem`. A request with no response can have committed, so its recovery is `check`. */
export function change(path, body = {}, { signal } = {}) {
  return post(path, body, signal, "check");
}

/** After the deletion of the passkey `credentialId` (base64url): the provider removes it. `false` with no Signals
 * API. */
export function signalDeleted({ rpId, credentialId }) {
  return notify("signalUnknownCredential", { rpId, credentialId });
}

/** After a change of the passkeys of the account `userId` (its user handle, base64url): the provider keeps only the
 * passkeys of `credentialIds`. `false` with no Signals API. */
export function signalAccepted({ rpId, userId, credentialIds }) {
  return notify("signalAllAcceptedCredentials", { rpId, userId, allAcceptedCredentialIds: credentialIds });
}

/** After a rename of the account `userId`: the provider shows `name` and `displayName`. `false` with no Signals API. */
export function signalRenamed({ rpId, userId, name, displayName }) {
  return notify("signalCurrentUserDetails", { rpId, userId, name, displayName });
}

async function notify(method, details) {
  const call = globalThis.PublicKeyCredential?.[method];
  if (!call) return false;
  await call.call(PublicKeyCredential, details);
  return true;
}

// The most attempts of a request that commits nothing, while it gets 503.
const ATTEMPTS = 5;

// Only a "restart" request can repeat on 503. An aborted finish can still commit.
async function post(path, body, signal, lost) {
  const headers = { "Content-Type": "application/json" };
  const init = { method: "POST", credentials: "same-origin", headers, body: JSON.stringify(body), signal };
  for (let attempt = 1; ; attempt++) {
    const response = await fetch(path, init).catch((error) => {
      throw lost === "restart" && signal?.aborted ? error : new Problem(lost, 0);
    });
    if (response.status !== 503 || lost !== "restart" || attempt === ATTEMPTS) return answer(response);
    const wait = Math.min(Number(response.headers.get("Retry-After")) || 1, 10) * 1000;
    await new Promise((resolve) => setTimeout(resolve, wait));
  }
}

// A read: its JSON, or `null` with no session.
async function read(path) {
  const response = await fetch(path, { credentials: "same-origin" }).catch(() => {
    throw new Problem("restart", 0);
  });
  return response.status === 403 ? null : answer(response);
}

// The JSON of `response`, or its Problem.
async function answer(response) {
  if (response.ok) {
    const age = response.headers.get("rsauthnz-assertion-max-age");
    if (age !== null) refreshAt = Number(age) > 0 ? performance.now() + Number(age) * 800 : Infinity;
    return response.json();
  }
  const problem = await response.json().catch(() => ({}));
  const known = ["restart", "check", "verify", "forget"].includes(problem.recovery);
  throw new Problem(known ? problem.recovery : "refuse", response.status, problem.type);
}
