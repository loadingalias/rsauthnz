// The page script of `cargo xtask portable`. It starts one dedicated Worker, which runs the core, and shows the approval
// component of each review of `reviews/` under the Content Security Policy of the page. It posts one report to the
// server of the command: the user agent, the report of the Worker, and the lines of the page cases.
import { asserted, providerSignIn, providerSignOut, session } from "/rsauthnz.js";

const worker = new Promise((resolve) => {
  const worker = new Worker("worker.js");
  worker.onmessage = (event) => resolve(event.data);
  worker.onerror = (event) => {
    event.preventDefault();
    resolve(`worker error: ${event.message}\n`);
  };
});

// The element of the review `instance`, after its `reviewed` or `failed` event.
const outcome = (instance) =>
  new Promise((resolve) => {
    const element = document.querySelector(`rsauthnz-approval[query="?instance=${instance}"]`);
    element.addEventListener("reviewed", () => resolve({ element, shown: true }));
    element.addEventListener("failed", () => resolve({ element, shown: false }));
  });

// The card of each kind: its title, each label with the HTML of its value, the status, and the buttons.
function card({ element, shown }) {
  if (!shown) return ["approval card: FAIL the card refused"];
  const root = element.shadowRoot;
  const section = root.querySelector("section");
  const title = section.querySelector("h2").textContent;
  const lines = [`approval card: ${title}`];
  let text = title;
  for (const row of section.querySelectorAll("dl > div")) {
    const [label, value] = row.children;
    lines.push(`approval card: ${label.textContent} = ${value.innerHTML}`);
    text += label.textContent + value.textContent;
  }
  const only = section.textContent === text ? "ok" : `FAIL ${section.textContent}`;
  lines.push(`approval card text: ${only} only the title, the labels, and the values`);
  const titles = [...root.querySelectorAll("section")].map((card) => {
    const title = card.querySelector("h2");
    return card.getAttribute("aria-labelledby") === title.id ? title.textContent : "FAIL";
  });
  lines.push(`approval set: ${titles.join(", ")}, each card labelled by its own title`);
  lines.push(`approval status: ${root.querySelector("p").textContent}`);
  lines.push(`approval buttons: ${[...root.querySelectorAll("button")].map((button) => button.textContent).join(", ")}`);
  return lines;
}

// A refused value must leave the card and the button absent.
function refusal({ element, shown }) {
  const instance = element.getAttribute("query").slice("?instance=".length);
  const empty = !shown && !element.shadowRoot.querySelector("section, button");
  return `approval card refusal ${instance}: ${empty ? "ok no card and no button" : "FAIL"}`;
}

// An explicit pre-effect refusal can repeat once. A lost reply cannot repeat a change.
async function assertionRecovery() {
  let refused = 0;
  const reply = await asserted(() => {
    refused++;
    return new Response('{"recovery":"refresh"}', { status: 401 });
  });
  let lost = 0;
  const failure = new Error("lost reply");
  const cause = await asserted(() => { lost++; throw failure; }).catch((error) => error);
  return `assertion recovery: ${refused === 2 && reply.status === 401 && lost === 1 && cause === failure ? "ok" : "FAIL"} one repeat after refusal and none after a lost reply`;
}

// An answer that asks for a renewal gets one request, which outlives the page. Its failure does not reach the caller.
async function renewal() {
  const original = globalThis.fetch;
  const calls = [];
  try {
    globalThis.fetch = async (path, init) => {
      calls.push(path, init?.keepalive);
      if (path !== "/session") throw new TypeError("lost reply");
      return new Response('{"name":"alice","renew":true}');
    };
    const { name } = await session();
    return name === "alice" && calls.join() === "/session,,/sessions/renew,true" ? "ok" : "FAIL";
  } catch (error) {
    return "FAIL " + error.name;
  } finally {
    globalThis.fetch = original;
  }
}

// Supply the browser API and the site replies. A refusal must never start a redirect.
async function fedcm() {
  const issuer = "https://id.example";
  const options = "/provider/fedcm/options";
  const finish = "/provider/fedcm/finish";
  const paths = [];
  const original = globalThis.fetch;
  const identity = Object.getOwnPropertyDescriptor(globalThis, "IdentityCredential");
  const credentials = Object.getOwnPropertyDescriptor(navigator, "credentials");
  const restore = (object, key, value) => value ? Object.defineProperty(object, key, value) : delete object[key];
  let cancel = false;
  let posted = false;
  try {
    globalThis.fetch = async (path, init) => {
      paths.push(path);
      if (path === finish) {
        posted = init.method === "POST" && init.headers["Content-Type"] === "application/jwt"
          && init.body === "signed" && init.redirect === "error" && new Request(path, init).credentials === "same-origin";
        return new Response('{"recovery":"restart"}', { status: 409 });
      }
      const provider = { configURL: issuer + "/config", clientId: "app", params: { nonce: "once" } };
      return new Response(JSON.stringify(path === options ? provider : { address: "#redirect" }));
    };
    Object.defineProperty(globalThis, "IdentityCredential", { configurable: true, value: undefined });
    const reason = await providerSignIn(issuer);
    const fallback = reason === "browser-unsupported" && location.hash === "#redirect"
      && paths.join() === "/provider/sign-in";
    history.replaceState(null, "", location.pathname + location.search);
    Object.defineProperty(globalThis, "IdentityCredential", { configurable: true, value: class {} });
    const get = async ({ identity }) => {
      if (cancel) throw new DOMException("Cancelled", "NotAllowedError");
      const [provider] = identity.providers;
      if (identity.mode === "active" && provider.configURL === issuer + "/config"
          && provider.clientId === "app" && provider.params.nonce === "once") return { token: "signed" };
    };
    Object.defineProperty(navigator, "credentials", { configurable: true, value: { get } });
    paths.length = 0;
    const refused = await providerSignIn(issuer).catch((error) => error.status === 409);
    cancel = true;
    const stopped = await providerSignIn(issuer).catch((error) => error.name === "NotAllowedError");
    return fallback && posted && refused === true && stopped === true && !location.hash
      && paths.join() === [options, finish, options].join() ? "ok" : "FAIL";
  } catch (error) {
    return "FAIL " + error.name;
  } finally {
    globalThis.fetch = original;
    restore(globalThis, "IdentityCredential", identity);
    restore(navigator, "credentials", credentials);
  }
}

// Inspect the browser's submission before it leaves this origin.
async function logout() {
  const original = globalThis.fetch;
  const endpoint = "https://id.example/logout";
  const fields = {
    id_token_hint: "signed.hint.value", client_id: "app",
    post_logout_redirect_uri: location.origin + "/provider/logged-out", state: "return",
  };
  let starts = 0;
  let posts = 0;
  let valid = false;
  const inspect = (event) => {
    event.preventDefault();
    const form = event.target;
    const body = new FormData(form);
    posts++;
    valid = form.method === "post" && form.action === endpoint && [...body].length === 4
      && Object.entries(fields).every(([name, value]) => body.get(name) === value);
    form.remove();
  };
  try {
    document.addEventListener("submit", inspect);
    globalThis.fetch = async (path, init) => {
      starts++;
      if (path !== "/provider/sign-out" || init.method !== "POST" || init.redirect !== "error") throw Error();
      return new Response(JSON.stringify({ endpoint, ...fields }));
    };
    await providerSignOut();
    return starts === 1 && posts === 1 && valid ? "ok" : "FAIL";
  } catch (error) {
    return "FAIL " + error.name;
  } finally {
    globalThis.fetch = original;
    document.removeEventListener("submit", inspect);
  }
}

let evaluated = false;
try {
  evaluated = eval("true");
} catch {}
const csp = globalThis.inline || evaluated ? "FAIL" : "ok";
// Listen to every element before the component starts its reviews. The replies can arrive in any order.
const reviews = Promise.all(["kinds", "number", "choice", "time", "kind"].map(outcome));
await import("/rsauthnz-approval.js");
const [accepted, ...refused] = await reviews;
const results = await worker;
const lines = [...card(accepted), ...refused.map(refusal), await assertionRecovery(),
  `renewal: ${await renewal()} one request after an answer that asks for it, and no error from its lost reply`,
  `fedcm: ${await fedcm()} redirect without support and stop on refusal`,
  `logout: ${await logout()} one POST with the hint only in the form`,
  `csp: ${csp} an inline script and eval do not run`];
const report = `${navigator.userAgent}\n${results}${lines.join("\n")}\n`;
fetch(`/report${location.search}`, { method: "POST", body: report });
