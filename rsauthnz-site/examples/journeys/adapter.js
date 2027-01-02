// The cases of the browser module that no journey reaches. They give the replies of the site.
import { asserted, providerSignIn, providerSignOut, session } from "/rsauthnz.js";

// An explicit pre-effect refusal can repeat once. A lost reply cannot repeat a change.
async function assertion() {
  let refused = 0;
  const reply = await asserted(() => {
    refused++;
    return new Response('{"recovery":"refresh"}', { status: 401 });
  });
  let lost = 0;
  const failure = new Error("lost reply");
  const cause = await asserted(() => { lost++; throw failure; }).catch((error) => error);
  return refused === 2 && reply.status === 401 && lost === 1 && cause === failure;
}

// An answer that asks for a renewal gets one request, which outlives the page. Its failure does not reach the caller.
async function renewal() {
  const calls = [];
  globalThis.fetch = async (path, init) => {
    calls.push(path, init?.keepalive);
    if (path !== "/session") throw new TypeError("lost reply");
    return new Response('{"name":"alice","renew":true}');
  };
  const { name } = await session();
  return name === "alice" && calls.join() === "/session,,/sessions/renew,true";
}

// Supply the browser API and the site replies. A refusal must never start a redirect.
async function fedcm() {
  const issuer = "https://id.example";
  const options = "/provider/fedcm/options";
  const finish = "/provider/fedcm/finish";
  const paths = [];
  let posted = false;
  globalThis.fetch = async (path, init) => {
    paths.push(path);
    if (path === finish) {
      posted = init.method === "POST" && init.headers["Content-Type"] === "application/jwt"
        && init.body === "signed" && init.redirect === "error" && new Request(path, init).credentials === "same-origin";
      return new Response('{"recovery":"restart"}', { status: 409 });
    }
    const provider = { configURL: `${issuer}/config`, clientId: "app", params: { nonce: "once" } };
    return new Response(JSON.stringify(path === options ? provider : { address: "#redirect" }));
  };
  const supply = (object, name, value) => Object.defineProperty(object, name, { configurable: true, value });
  supply(globalThis, "IdentityCredential", undefined);
  await providerSignIn(issuer);
  const fallback = location.hash === "#redirect" && paths.splice(0).join() === "/provider/sign-in";
  history.replaceState(null, "", location.pathname);
  let cancel = false;
  supply(globalThis, "IdentityCredential", class {});
  supply(navigator, "credentials", {
    get: async ({ identity }) => {
      if (cancel) throw new DOMException("Cancelled", "NotAllowedError");
      const [provider] = identity.providers;
      return identity.mode === "active" && provider.configURL === `${issuer}/config` && provider.clientId === "app"
        && provider.params.nonce === "once" && { token: "signed" };
    },
  });
  const refused = await providerSignIn(issuer).catch((error) => error.status === 409);
  cancel = true;
  const stopped = await providerSignIn(issuer).catch((error) => error.name === "NotAllowedError");
  return fallback && posted && refused === true && stopped === true && !location.hash
    && paths.join() === [options, finish, options].join();
}

// Inspect the browser's submission before it leaves this origin.
async function logout() {
  const endpoint = "https://id.example/logout";
  const fields = {
    id_token_hint: "signed.hint.value", client_id: "app",
    post_logout_redirect_uri: `${location.origin}/provider/logged-out`, state: "return",
  };
  let starts = 0;
  const posts = [];
  document.addEventListener("submit", (event) => {
    event.preventDefault();
    const form = event.target;
    const body = new FormData(form);
    posts.push(form.method === "post" && form.action === endpoint && [...body].length === 4
      && Object.entries(fields).every(([name, value]) => body.get(name) === value));
    form.remove();
  }, { once: true });
  globalThis.fetch = async (path, init) => {
    starts++;
    if (path !== "/provider/sign-out" || init.method !== "POST" || init.redirect !== "error") throw Error();
    return new Response(JSON.stringify({ endpoint, ...fields }));
  };
  await providerSignOut();
  return starts === 1 && posts.join() === "true";
}

const { fetch } = globalThis;

/** Each case with its name, in the order of the report. */
export const cases = [
  ["assertion recovery: one repeat after refusal and none after a lost reply", assertion],
  ["renewal: one request after an answer that asks for it, and no error from its lost reply", renewal],
  ["fedcm: redirect without support and stop on refusal", fedcm],
  ["logout: one POST with the hint only in the form", logout],
].map(([name, run]) => [name, async () => {
  try {
    if (!await run()) throw Error("another result");
  } finally {
    globalThis.fetch = fetch;
  }
}]);
