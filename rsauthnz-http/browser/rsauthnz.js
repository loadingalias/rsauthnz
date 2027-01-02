// The guide "Call the site from a page" gives the answer of each call, and if it needs a recent sign-in.

/** Follow `recovery`. For "check", load the current state. Never repeat the request.
 * `status` is 0 without a response. `type` is the optional problem URI. */
export class Problem extends Error {
  constructor(recovery, status, type) {
    super(`rsauthnz: ${recovery} (${status})`);
    Object.assign(this, { name: "Problem", recovery, status, type });
  }
}

/** WebAuthn capabilities, or an empty object without WebAuthn. */
export const capabilities = async () => (await globalThis.PublicKeyCredential?.getClientCapabilities?.()) ?? {};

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
    const json = await post(options, {}, "restart", { signal });
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(json);
    if (consent && !(await consent(publicKey))) return null;
    const request = { publicKey, signal };
    let end;
    if (conditional) {
      // A conditional request has no timeout, but its challenge ends.
      end = AbortSignal.timeout(json.timeout || 300000);
      request.mediation = "conditional";
      request.signal = signal ? AbortSignal.any([signal, end]) : end;
    }
    let credential;
    try {
      credential = await navigator.credentials.get(request);
    } catch (error) {
      if (end?.aborted && !signal?.aborted) continue;
      throw error;
    }
    try {
      return await change(finish, credential.toJSON(), { signal });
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
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(await post(options, body, "restart", { signal }));
  if (consent && !(await consent(publicKey))) return null;
  const request = { publicKey, signal };
  if (conditional) request.mediation = "conditional";
  const credential = await navigator.credentials.create(request);
  return change(finish, credential.toJSON(), { signal });
}

// The passkey of the routes `path`/options and `path`/finish.
const registerAt = (path, body, { signal, consent } = {}) =>
  register({ options: `${path}/options`, finish: `${path}/finish`, body, signal, consent });

/** Create an account with its first passkey. Sign in next. */
export const signUp = (name, options) => registerAt("/sign-up", { name }, options);

export const signOut = () => change("/sign-out");

/** End this session, then POST its hint to the provider. */
export async function providerSignOut() {
  const request = await change("/provider/sign-out", {}, { redirect: "error" });
  sessionStorage.setItem("rsauthnz.logout", request.state);
  const form = Object.assign(document.createElement("form"), { method: "post", action: request.endpoint });
  for (const name of ["id_token_hint", "client_id", "post_logout_redirect_uri", "state"]) {
    form.append(Object.assign(document.createElement("input"), { type: "hidden", name, value: request[name] }));
  }
  document.body.append(form);
  addEventListener("pagehide", () => form.remove(), { once: true });
  form.requestSubmit();
}

/** The account of this session, or `null`. */
export const session = () => read("/session");

/** The sessions of the account. Each time is in Unix seconds. */
export const sessions = () => list("sessions");

export const revoke = (key) => change("/sessions/revoke", { key });

/** Renew this session when half of its idle time passed. `session`, `account`, and `asserted` do this. */
export const renew = () => change("/sessions/renew", {}, { keepalive: true });

let refreshAt = Infinity;
let refreshing;
const refreshAssertion = () => refreshing ??= post("/sessions/assertion", {}, "restart")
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

/** A page of the changes of the account, the newest first: `{ activity, next }`. */
export const activity = (after) => read("/activity", after);

// Opens the provider. The page of its callback then opens `next` (`provider.js`).
const leave = ({ address }, next) => {
  sessionStorage.setItem("rsauthnz.next", next);
  location.assign(address);
};
const startProvider = async (path, body, next = location.href) => leave(await post(path, body, "restart"), next);

/** Sign in at the provider `issuer`. The browser then opens `next`, a page of this site. The default is this page. */
export async function providerSignIn(issuer, next = location.href) {
  const redirect = () => startProvider("/provider/sign-in", { issuer }, next);
  if (!globalThis.IdentityCredential || !navigator.credentials?.get) return redirect();
  const provider = await post("/provider/fedcm/options", { issuer }, "restart");
  if (provider.address) return leave(provider, next);
  let credential;
  try {
    credential = await navigator.credentials.get({ identity: { mode: "active", providers: [provider] } });
  } catch (error) {
    if (error.name === "NotSupportedError") return redirect();
    throw error;
  }
  const headers = { "Content-Type": "application/jwt" };
  await change("/provider/fedcm/finish", {}, { redirect: "error", headers, body: credential.token });
  history.replaceState(null, "", next);
  location.reload();
}
export const providerSignUp = (issuer, name, next) => startProvider("/provider/sign-up", { issuer, name }, next);
export const linkProvider = (issuer, next) => startProvider("/provider/link", { issuer }, next);
export const connectProvider = (issuer, next) => startProvider("/provider/connect", { issuer }, next);
export const providerLinks = async () => (await read("/provider/links"))?.links ?? [];
export const unlinkProvider = ({ issuer, subject }) => change("/provider/unlink", { issuer, subject });

export const addPasskey = (options) => registerAt("/passkeys/add", {}, options);

export const renamePasskey = (id, name) => change("/passkeys/rename", { id, name: name.normalize("NFC") });

/** Removes the passkey `id`, and the provider forgets it. */
export async function removePasskey(id) {
  const { rpId } = await change("/passkeys/remove", { id });
  await signalDeleted({ rpId, credentialId: id });
}

export const renameAccount = async (name, displayName) =>
  signalRenamed(await change("/account/rename", { name, displayName: displayName.normalize("NFC") }));

/** The data of the account. */
export async function exportAccount() {
  const page = (after) => post("/account/export", { after }, "restart");
  const data = await page();
  while (data.next) {
    const more = await page(data.next);
    for (const name of ["sessions", "agents", "activity"]) data[name].push(...more[name]);
    data.next = more.next;
  }
  return data;
}

/** Erases the account `name` for good, and the provider forgets its passkeys. */
export async function eraseAccount(name) {
  const { rpId, userId, ...open } = await change("/account/erase", { name });
  await signalAccepted({ rpId, userId, credentialIds: [] });
  return open;
}

/** An invitation of a new account `name`, for its recipient. */
export const invite = async (name) => (await change("/invitations", { name })).invitation;

/** Makes the account of `invitation` and its first passkey. Sign in next. */
export const activate = (invitation, options) => registerAt("/invitation", { invitation }, options);

/** A new recovery code of the account, which ends the earlier one. Show it once. */
export const recoveryCode = async () => (await change("/recovery-code")).code;

/** The CLI of a user code. */
export const cliRequest = (code) => change("/cli/request", { code });

/** Approve the reviewed account. Follow `redirect` for a local CLI. */
export const cliApprove = (code, accountId) => change("/cli/approve", { code, accountId });

/** Ends the CLI request of a user code. */
export const cliDecline = (code) => change("/cli/decline", { code });

/** The agent of a user code. Show the verified `workload` first, and the `name` as the claim of the agent. */
export const agentRequest = (code) => change("/agents/request", { code });

/** Approve the reviewed account. `grant` is the first grant of the agent: the `grant` of the request, or a narrower one.
 * Follow `redirect` to the agent. */
export const agentApprove = (code, accountId, grant) => change("/agents/approve", { code, accountId, ...terms(grant) });

/** Ends the agent request of a user code. */
export const agentDecline = (code) => change("/agents/decline", { code });

/** A new pairing code for an agent of the person, with `grant` as the first grant of the agent. Show it once. */
export const pairingCode = async (grant) => (await change("/agents/offer", terms(grant))).code;

/** Approves each run of a workload, such as a CI workflow, with a grant: `{ name, issuer, subject, claims, permissions,
 * deadline }`. Put the `agent` of the answer into the workflow. */
export const approveWorkload = (workload) => change("/agents/workload", { ...workload, ...terms(workload) });

/** Ends the agent `agent` and each of its grants. */
export const revokeAgent = (agent) => change("/agents/revoke", { agent });

/** The agents of the account, each with its `grant`, or null for no access. */
export const agents = () => list("agents");

/** Gives the agent `agent` the grant `{ permissions: [{ resource, action, approval, budget }], deadline, allowance }`,
 * which replaces its earlier one. The optional `allowance` lets the agent enroll child agents. */
export const grant = (agent, grant) => change("/grants", { agent, ...terms(grant) });

/** Ends the grant of the agent `agent`. */
export const revokeGrant = (agent) => change("/grants/revoke", { agent });

/** The OAuth request of this consent page: `{ client, resource, requested }`. An invalid one sends the browser back to
 * its client. */
export async function authorization(query = location.search) {
  const answer = await change("/oauth/authorization", { query });
  if (answer.redirect) location.assign(answer.redirect);
  return answer;
}

/** Approves this OAuth request with `grant`, and sends the browser to the client. */
export const approveClient = async (grant, query = location.search) =>
  location.assign((await change("/oauth/approve", { query, ...terms(grant) })).redirect);

/** Declines this OAuth request, and sends the browser to the client. */
export const denyClient = async (query = location.search) =>
  location.assign((await change("/oauth/deny", { query })).redirect);

// The terms of a grant. Its deadline is a Date, or the Unix seconds of an answer.
const terms = (grant) => {
  const { permissions, allowance, deadline } = grant ?? {};
  return { permissions, allowance, deadline: deadline instanceof Date ? Math.floor(deadline / 1000) : deadline };
};

/** What waits for the decision of this person: `{ approvals, requests }`. */
export const approvals = () => read("/approvals");

/** The pending approvals of the query of this page, `?instance=` once for each. Render each field of each `operation`
 * with its label, as text, before the approval. */
export const approvalReview = (query = location.search) => post("/approvals/review", { query }, "restart");

/** Approves `review`, the answer of `approvalReview`, with one passkey: `{ instances }`. */
export async function approvalApprove(review, { signal } = {}) {
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(review.options);
  const credential = await navigator.credentials.get({ publicKey, signal });
  return change(`/approvals/approve?set=${review.set}`, credential.toJSON(), { signal });
}

/** Denies `review`. The agent gets the text `reason`, and asks again only later. */
export const approvalDeny = (review, { reason, ...init } = {}) =>
  change("/approvals/deny", { set: review.set, reason }, init);

/** Recovers the account `name` with a new passkey, and signs in. Each other passkey and session ends, and the code too:
 * give the person a new one. */
export const recover = (name, code, options) => registerAt("/recover", { name, code }, options);

/** POST JSON once. A lost response gives a Problem with recovery "check". `init` is for `fetch`, such as a `signal`. */
export const change = (path, body, init) => post(path, body, "check", init);

// Each signal returns false without the Signals API. Credential IDs use base64url.
export const signalDeleted = ({ rpId, credentialId }) => notify("signalUnknownCredential", { rpId, credentialId });

/** Keep only the listed passkeys of this user. */
export const signalAccepted = ({ rpId, userId, credentialIds }) =>
  notify("signalAllAcceptedCredentials", { rpId, userId, allAcceptedCredentialIds: credentialIds });

/** Update the names shown by the provider: `{ rpId, userId, name, displayName }`. */
export const signalRenamed = (details) => notify("signalCurrentUserDetails", details);

async function notify(method, details) {
  if (!globalThis.PublicKeyCredential?.[method]) return false;
  await PublicKeyCredential[method](details);
  return true;
}

// The most attempts while a request that commits nothing gets 503.
const ATTEMPTS = 5;

// Only a "restart" request can repeat on 503. An aborted finish can still commit.
async function post(path, body = {}, lost, init) {
  const headers = { "Content-Type": "application/json" };
  const request = { method: "POST", headers, body: JSON.stringify(body), ...init };
  for (let attempt = 1; ; attempt++) {
    const response = await fetch(path, request).catch((error) => {
      throw lost === "restart" && init?.signal?.aborted ? error : new Problem(lost, 0);
    });
    if (response.status !== 503 || lost !== "restart" || attempt === ATTEMPTS) return answer(response);
    const wait = Math.min(Number(response.headers.get("Retry-After")) || 1, 10) * 1000;
    await new Promise((resolve) => setTimeout(resolve, wait));
  }
}

// A read: its JSON, or `null` with no session.
export async function read(path, after) {
  const response = await fetch(after ? `${path}?after=${after}` : path).catch(() => {
    throw new Problem("restart", 0);
  });
  return response.status === 403 ? null : answer(response);
}

// The items of each page of a list, or none with no session.
async function list(name, after) {
  const page = await read(`/${name}`, after);
  const items = page?.[name] ?? [];
  return page?.next ? items.concat(await list(name, page.next)) : items;
}

// The JSON of `response`, or its Problem.
async function answer(response) {
  if (response.ok) {
    const age = response.headers.get("rsauthnz-assertion-max-age");
    if (age !== null) refreshAt = Number(age) > 0 ? performance.now() + Number(age) * 800 : Infinity;
    const body = await response.json();
    // After a failed renewal, a later answer asks again.
    if (body.renew) await renew().catch(() => {});
    return body;
  }
  const problem = await response.json().catch(() => ({}));
  const known = ["restart", "check", "verify", "forget"].includes(problem.recovery);
  throw new Problem(known ? problem.recovery : "refuse", response.status, problem.type);
}
