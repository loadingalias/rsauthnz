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
      // A conditional request has no timeout, but its challenge ends.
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

/** Create an account with its first passkey. Sign in next. */
export const signUp = (name, { signal, consent } = {}) =>
  register({ options: "/sign-up/options", finish: "/sign-up/finish", body: { name }, signal, consent });

export const signOut = () => change("/sign-out");

/** End this session, then POST its hint to the provider. */
export async function providerSignOut() {
  const request = await post("/provider/sign-out", {}, undefined, "check", "error");
  sessionStorage.setItem("rsauthnz.logout", request.state);
  const form = document.createElement("form");
  form.method = "post";
  form.action = request.endpoint;
  for (const name of ["id_token_hint", "client_id", "post_logout_redirect_uri", "state"]) {
    const input = document.createElement("input");
    input.type = "hidden";
    input.name = name;
    input.value = request[name];
    form.append(input);
  }
  document.body.append(form);
  addEventListener("pagehide", () => form.remove(), { once: true });
  form.requestSubmit();
}

/** The account of this session, `{ rpId, userId, name, displayName }`, or `null`. */
export const session = () => read("/session");

/** The sessions of the account: `{ key, current, started }`, `started` in Unix seconds. */
export const sessions = async () => (await read("/sessions"))?.sessions ?? [];

/** A different session needs a recent sign-in. */
export const revoke = (key) => change("/sessions/revoke", { key });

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

// A link or an unlink needs a recent sign-in.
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
export const connectProvider = (issuer) => startProvider("/provider/connect", { issuer });
export const providerLinks = async () => (await read("/provider/links"))?.links ?? [];
export const unlinkProvider = ({ issuer, subject }) => change("/provider/unlink", { issuer, subject });

/** Adds a passkey to the account. It needs a recent sign-in (recovery `verify`). */
export const addPasskey = ({ signal, consent } = {}) =>
  register({ options: "/passkeys/add/options", finish: "/passkeys/add/finish", signal, consent });

export const renamePasskey = (id, name) => change("/passkeys/rename", { id, name: name.normalize("NFC") });

/** Removes the passkey `id`, and the provider forgets it. It needs a recent sign-in. */
export async function removePasskey(id) {
  const { rpId } = await change("/passkeys/remove", { id });
  await signalDeleted({ rpId, credentialId: id });
}

/** A new account name needs a recent sign-in. */
export const renameAccount = async (name, displayName) =>
  signalRenamed(await change("/account/rename", { name, displayName: displayName.normalize("NFC") }));

/** The data of the account, as one object. It needs a recent sign-in. */
export async function exportAccount() {
  const page = (after) => post("/account/export", { after }, undefined, "restart");
  const data = await page();
  while (data.next) {
    const { sessions, agents, next } = await page(data.next);
    data.sessions.push(...sessions);
    data.agents.push(...agents);
    data.next = next;
  }
  return data;
}

/** Erases the account `name` for good, and the provider forgets its passkeys. It needs a recent sign-in. */
export const eraseAccount = async (name) =>
  signalAccepted({ ...(await change("/account/erase", { name })), credentialIds: [] });

/** An invitation of a new account `name`: a value for its recipient. */
export const invite = async (name) => (await change("/invitations", { name })).invitation;

/** Makes the account of `invitation` and its first passkey. Then sign in with it. */
export const activate = (invitation, { signal, consent } = {}) =>
  register({ options: "/invitation/options", finish: "/invitation/finish", body: { invitation }, signal, consent });

/** A new recovery code of the account, which ends the earlier one. Show it once. It needs a recent sign-in. */
export const recoveryCode = async () => (await change("/recovery-code")).code;

/** The CLI of the user code `code`, for the review of the person: `{ name, account, accountId, fingerprint, loopback,
 * approved }`. */
export const cliRequest = (code) => change("/cli/request", { code });

/** Approve the reviewed account after a recent sign-in. Follow `redirect` for a local CLI. */
export const cliApprove = (code, accountId) => change("/cli/approve", { code, accountId });

/** The agent of the user code `code`, for the review of the person: `{ agent, workload, name, fingerprint, route,
 * loopback, approved, created, ends, account, accountId }`. Show the verified `workload` `{ issuer, subject }` first,
 * and the `name` as the claim of the agent. */
export const agentRequest = (code) => change("/agents/request", { code });

/** Approve the reviewed account after a recent sign-in. Follow `redirect` to the agent. */
export const agentApprove = (code, accountId) => change("/agents/approve", { code, accountId });

/** Declines the agent of the user code `code`: its request ends. */
export const agentDecline = (code) => change("/agents/decline", { code });

/** A new pairing code, which the person copies into their agent. Show it once. It needs a recent sign-in. */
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

/** The OAuth request of this consent page: `{ client, resource, requested }`. An invalid request sends the browser back
 * to its client. */
export async function authorization(query = location.search) {
  const answer = await change("/oauth/authorization", { query });
  if (answer.redirect) location.assign(answer.redirect);
  return answer;
}

/** Approves this OAuth request with `permissions` until the Date `deadline`, and sends the browser to the client. It
 * needs a recent sign-in. */
export const approveClient = async (permissions, deadline, query = location.search) =>
  location.assign((await change("/oauth/approve", { query, permissions, deadline: seconds(deadline) })).redirect);

/** Declines this OAuth request, and sends the browser to the client. */
export const denyClient = async (query = location.search) =>
  location.assign((await change("/oauth/deny", { query })).redirect);

const seconds = (date) => Math.floor(date.getTime() / 1000);

/** The pending approvals of the query of this page, `?instance=` once for each: `{ agent, expires, set, operations,
 * options }`. Render each field of each `operation` with its label, as text, before the approval. */
export const approvalReview = (query = location.search) => post("/approvals/review", { query }, undefined, "restart");

/** Approves the operations of `review`, the answer of `approvalReview`, with one passkey: `{ instances }`. */
export async function approvalApprove(review, { signal } = {}) {
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(review.options);
  const credential = await navigator.credentials.get({ publicKey, signal });
  return change(`/approvals/approve?set=${review.set}`, credential.toJSON(), { signal });
}

/** Denies the operations of `review`. Each new request of the agent refuses until the end of its cool-down. */
export const approvalDeny = (review, { signal } = {}) => change("/approvals/deny", { set: review.set }, { signal });

/** Recovers the account `name` with its recovery code and a new passkey, and signs in. Each other passkey and session
 * ends, and the code too: give the person a new one. */
export const recover = (name, code, { signal, consent } = {}) =>
  register({ options: "/recover/options", finish: "/recover/finish", body: { name, code }, signal, consent });

/** POST JSON once. A lost response gives a Problem with recovery "check". */
export function change(path, body = {}, { signal } = {}) {
  return post(path, body, signal, "check");
}

// Each signal returns false without the Signals API. Credential IDs use base64url.
export function signalDeleted({ rpId, credentialId }) {
  return notify("signalUnknownCredential", { rpId, credentialId });
}

/** Keep only the listed passkeys of this user. */
export function signalAccepted({ rpId, userId, credentialIds }) {
  return notify("signalAllAcceptedCredentials", { rpId, userId, allAcceptedCredentialIds: credentialIds });
}

/** Update the names shown by the provider. */
export function signalRenamed({ rpId, userId, name, displayName }) {
  return notify("signalCurrentUserDetails", { rpId, userId, name, displayName });
}

async function notify(method, details) {
  const call = globalThis.PublicKeyCredential?.[method];
  if (!call) return false;
  await call.call(PublicKeyCredential, details);
  return true;
}

// The most attempts while a request that commits nothing gets 503.
const ATTEMPTS = 5;

// Only a "restart" request can repeat on 503. An aborted finish can still commit.
async function post(path, body, signal, lost, redirect) {
  const headers = { "Content-Type": "application/json" };
  const init = { method: "POST", credentials: "same-origin", redirect, headers, body: JSON.stringify(body), signal };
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
