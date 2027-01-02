// A person uses each component of the site in a frame, with their agents and their CLI. The report has one line for
// each journey. The first failure ends the run, because each journey starts from the state of the one before it.
import { cases } from "./adapter.js";
import { activity, reviews } from "./reviews.js";

// A name that gives elements to a component that makes markup from it.
const MARKUP = "<img src=x onerror=alert(1)><b>Bo</b>";

/** What the pages of the frame share (`device.js`). `passkey` is the number of the passkey that the person selects, or
 * the name of the error of a prompt that gives none. */
const device = globalThis.device = {
  run, passkeys: 0, passkey: undefined, page: undefined, select: undefined, file: undefined,
  answers: {}, signals: [], errors: [], events: new Set(),
};

// The result of the step `name` of the server.
async function run(name, body = "") {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  const response = await fetch(`/run/${name}`, { method: "POST", body: text });
  if (!response.ok) throw Error(`${name}: ${await response.text()}`);
  return response.text();
}
const json = async (name, body) => JSON.parse(await run(name, body));

let frame;
const page = () => frame.contentDocument;
const configure = (settings) => frame.contentWindow.configure(settings);
const roots = () => [...page().querySelectorAll("*")].map((element) => element.shadowRoot).filter(Boolean);
const root = (part) => page().querySelector(`rsauthnz-${part}`)?.shadowRoot;
const all = (selector) => roots().flatMap((root) => [...root.querySelectorAll(selector)]);
// The text of `node`. The space of an amount that stays in one line is a space here.
const plain = (node) => (node?.textContent ?? "").replaceAll("\u00a0", " ");

// The value of `look` as soon as it has one.
async function until(look, what) {
  for (let turn = 0; turn < 500; turn++) {
    const value = await look();
    if (value) return value;
    // Safari slows each timer of a page that no person sees, so the server keeps the time.
    await run("wait");
  }
  throw Error(`no ${what} on ${frame.contentWindow.location}: ${roots().map(plain).join(" | ")}`);
}

function equal(value, expected) {
  if (value !== expected) throw Error(`${value} is not ${expected}`);
}

// Opens the page `address` of the site in a new frame, which has the width of a small telephone.
async function open(address) {
  const { pathname, search, hash } = new URL(address, location.href);
  const src = pathname + search + hash;
  frame = Object.assign(document.createElement("iframe"), { width: 320, height: 640, title: "The site", src });
  const loaded = new Promise((resolve) => frame.addEventListener("load", resolve, { once: true }));
  document.body.replaceChildren(frame);
  await loaded;
}

// The visible control of `part` with the accessible name `name`.
const find = (part, name, selector = "a, button, summary") =>
  [...root(part)?.querySelectorAll(selector) ?? []].find((node) => {
    const own = node.ariaLabel ?? node.textContent;
    return node.checkVisibility() && (name instanceof RegExp ? name.test(own) : own === name);
  });

// Uses a control as a person with a keyboard does. The focus stays in the component, and nothing covers it.
async function press(part, name, selector) {
  const node = await until(() => find(part, name, selector), `control ${name} in ${part}`);
  node.focus();
  node.dispatchEvent(new KeyboardEvent("keyup", { key: "Tab", bubbles: true }));
  node.click();
  const here = () => page() === node.ownerDocument;
  await until(() => !here() || !root(part).querySelector("[aria-busy=true]"), `end of ${name}`);
  await until(() => {
    const { activeElement } = here() ? root(part) : {};
    const { x, y, width, height } = activeElement?.getBoundingClientRect() ?? {};
    return !here() || activeElement?.contains(root(part).elementFromPoint(x + width / 2, y + height / 2));
  }, `focus in view after ${name}`);
}

// Gives `value` to the visible field with the label `name`.
async function fill(part, name, value, within = "") {
  const own = (label) => [...label.childNodes].filter((node) => node !== label.control).map(plain).join("");
  const { control } = await until(() => [...root(part)?.querySelectorAll(`${within} label`) ?? []]
    .find((label) => label.checkVisibility() && own(label) === name), `field ${name} in ${part}`);
  control.value = value;
  control.dispatchEvent(new Event("input", { bubbles: true }));
}

// Gives the field of `part` a file with the text `text`, as the dialog of the browser does.
async function select(part, text) {
  const { control } = await until(() => root(part)?.querySelector("label"), `field of ${part}`);
  const files = new frame.contentWindow.DataTransfer();
  files.items.add(new File([text], "proof.txt"));
  control.files = files.files;
  control.dispatchEvent(new Event("change"));
  await until(() => !root(part).querySelector("[aria-busy=true]"), "end of the check");
}

// Gives an element a value as React and Vue do: a property when the element has one, and otherwise the attribute.
function give(element, name, value) {
  if (name in element) element[name] = value;
  else element.setAttribute(name, value);
}

const shows = (part, text) => until(() => plain(root(part)).includes(text), `text "${text}" in ${part}`);
const hides = (part, text) => until(() => !plain(root(part)).includes(text), `end of "${text}" in ${part}`);
// The secret that the component shows one time.
const secret = (part) =>
  until(() => root(part)?.querySelector("[role=status] code")?.textContent, `secret in ${part}`);
// The sentence of what the agent `name` can do with no question to the person, and the one that a form shows before the
// person gives its access.
const sentence = (name) => plain([...root("agents").querySelectorAll(".agent")]
  .find((entry) => plain(entry.querySelector("h3")) === name)?.querySelector(".most"));
const live = (part) => plain([...root(part).querySelectorAll(".live")].find((node) => node.checkVisibility()));

// Checks the page with each of its parts open: WCAG 2.2 AA in the light and the dark scheme, no element from a name, no
// value that is no text, no text over the edge, and no error.
async function check() {
  const closed = all("details:not([open])");
  for (const details of closed) details.open = true;
  // axe sees no color under the status line, which stays in view.
  for (const { style } of all("[role=status]")) style.position = "static";
  equal(all("img, b, script, style, iframe").length, 0);
  // The random letters of a secret can spell one of these words.
  const text = all("code").reduce((text, code) => text.replace(plain(code), ""), roots().map(plain).join());
  equal(/\[object|undefined|null|NaN|Invalid/.exec(text)?.[0], undefined);
  const { documentElement: html } = page();
  equal(html.scrollWidth, html.clientWidth);
  for (const colorScheme of ["light", "dark"]) {
    // axe takes a page with no color as white.
    Object.assign(html.style, { colorScheme, background: "Canvas", color: "CanvasText" });
    const found = await violations();
    if (found) throw Error(`${colorScheme}: ${found}`);
  }
  for (const { style } of all("[role=status]")) style.position = "";
  for (const details of closed) details.open = false;
  equal(device.errors.splice(0).join(), "");
}

async function violations() {
  const values = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
  const results = await frame.contentWindow.axe.run({ runOnly: { type: "tag", values } });
  // A result that axe leaves to a person fails too.
  return [...results.violations, ...results.incomplete].map(({ id, nodes }) =>
    `${id}: ${nodes.map((node) => `${node.target} ${node.failureSummary}`)}`).join("; ");
}

async function signIn(passkey = device.passkey) {
  device.passkey = passkey;
  await open("/settings");
  await press("sign-in", "Sign in with a passkey");
  await shows("sign-in", "Signed in as");
}

// The member `name` of the query that the browser brings to a program or to the identity provider.
const answered = (name) => until(() => {
  const { pathname, search } = frame.contentWindow.location;
  return pathname === "/run/callback" && new URLSearchParams(search).get(name);
}, `answer with ${name}`);

const ORDERS = { resource: "web:orders", action: "web:orders.place" };
/** The agent that signs each order. */
let agent;
const order = (id, cents) => json(`signed/orders?${agent}`, { id, article: MARKUP, cents });

// A new agent asks for `access`, or for none, and shows its code.
async function enroll(name, access) {
  const asked = await json("program/agents/enroll", { name, key: await run("agent"), ...access });
  agent = asked.agent;
  return asked;
}

const journeys = {
  async "sign-up"() {
    await open("/");
    await until(() => find("agents", "Make an account"), "sign-in");
    equal(all("button").filter((button) => plain(button) === "Sign in with a passkey").length, 1);
    equal(plain(page().querySelector("h1")), "<b>Example</b>");
    // Only a person who is signed in has a place to go to.
    const places = () => page().querySelector("nav").checkVisibility();
    equal(places(), false);
    await check();
    // axe sees the components: it finds this button with no name.
    const nameless = root("agents").appendChild(page().createElement("button"));
    equal((await violations()).split(":")[0], "button-name");
    nameless.remove();
    await fill("agents", "Name of a new account", "alice");
    await press("agents", "Make an account");
    await shows("agents", "You have no agents.");
    equal(places(), true);
    equal(device.signals.splice(0).map(([signal]) => signal).join(), "CurrentUserDetails,AllAcceptedCredentials");
    await check();
    await open("/settings");
    await shows("sign-in", "Signed in as alice.");
  },

  async names() {
    await fill("account", "Name that others see", MARKUP);
    await press("account", "Save the names");
    await shows("account", "Done.");
    await shows("sign-in", `Signed in as ${MARKUP}.`);
  },

  async passkeys() {
    await press("account", /^Change: /);
    await fill("account", "New name", "first");
    await press("account", /^Rename: /);
    await press("account", "Add a passkey");
    await press("account", /^Change: (?!first)/);
    await fill("account", "New name", MARKUP);
    await press("account", /^Rename: /);
    await press("account", "Change: first");
    device.signals.length = 0;
    await press("account", "Remove: first");
    equal(device.signals.splice(0)[0][0], "UnknownCredential");
    await press("account", `Change: ${MARKUP}`);
    await press("account", `Remove: ${MARKUP}`);
    await shows("account", "Your last way to sign in stays.");
  },

  async invitation() {
    const alice = device.passkey;
    await fill("invite", "Name of the new account", "bob");
    await press("invite", "Invite");
    const link = await secret("invite");
    await check();
    await press("sign-in", "Sign out");
    await open(link);
    await until(() => find("invitation", "Make your passkey"), "invitation");
    await check();
    await press("invitation", "Make your passkey");
    await shows("agents", "You have no agents.");
    await open("/settings");
    await shows("sign-in", "Signed in as bob.");
    await press("sign-in", "Sign out");
    await open(link);
    await press("invitation", "Make your passkey");
    await shows("invitation", "This invitation ended, or a person used it.");
    device.passkey = alice;
  },

  async "sign-in"() {
    // The developer opens the site at an origin that its passkeys do not have, and the console gets the reason.
    const alice = device.passkey;
    device.passkey = "SecurityError";
    await open("/settings");
    await press("sign-in", "Sign in with a passkey");
    await shows("sign-in", "The passkey request stopped. You can try again.");
    equal(device.errors.splice(0).length, 1);
    device.passkey = alice;
    // Another site never gets the person.
    await open("/settings?next=//evil.example/");
    await press("sign-in", "Sign in with a passkey");
    await shows("sign-in", "Signed in as");
    await press("sign-in", "Sign out");
    // A place of this page opens no other page, so the components go on.
    await open("/settings?next=%23place");
    await press("sign-in", "Sign in with a passkey");
    equal(frame.contentWindow.location.hash, "#place");
    await shows("sign-in", "Signed in as");
    await press("sign-in", "Sign out");
    // The challenge of the autofill ends, and the page gets another one.
    let starts = 0;
    device.answers["/sign-in/options"] = () => {
      starts++;
      return new Response('{"challenge":"AAAA","timeout":50}');
    };
    await open("/settings");
    await until(() => starts > 1, "second challenge");
    device.answers = {};
    await open("/settings");
    give(page().querySelector("rsauthnz-sign-in"), "next", "/cli");
    await (await until(() => device.select, "autofill"))();
    await shows("cli", "Review the request");
  },

  async "confirmation of a change"() {
    const alice = device.passkey;
    await run("clock", "360");
    await open("/settings");
    device.passkey = "NotAllowedError";
    await press("account", "Make a new code");
    await shows("account", "The passkey request stopped. You can try again.");
    device.passkey = 2;
    await press("account", "Make a new code");
    await shows("account", "You signed in to another account. Nothing changed.");
    await press("sign-in", "Sign out");
    await signIn(alice);
    await run("clock", "360");
    await press("account", "Make a new code");
    device.code = await secret("account");
    await hides("account", "Confirm this change");
  },

  async recovery() {
    // The code does not stay on the page of the next person.
    await press("sign-in", "Sign out");
    await hides("account", device.code);
    await press("sign-in", "I lost my passkeys");
    await fill("sign-in", "Name of the account", "alice");
    await fill("sign-in", "Recovery code", device.code);
    await press("sign-in", "Recover the account");
    await shows("sign-in", "Your other passkeys, sessions, and CLIs ended.");
    const next = await secret("sign-in");
    await press("sign-in", "Sign out");
    await open("/recover");
    await fill("recovery", "Name of the account", "alice");
    await fill("recovery", "Recovery code", device.code);
    await press("recovery", "Recover the account");
    await shows("recovery", "The name or the code is wrong, or the code ended.");
    await check();
    await fill("recovery", "Name of the account", "alice");
    await fill("recovery", "Recovery code", next);
    await press("recovery", "Recover the account");
    await secret("recovery");
  },

  async sessions() {
    // The person signs in on another computer too.
    const options = await run("browser/sign-in/options", "{}");
    await run("browser/sign-in/finish", await run(`get?${device.passkey}`, options));
    await open("/settings");
    await press("account", /^End: /);
    await until(() => !find("account", /^End: /), "end of the session");
    // A page with views adds an element again after another part of the page ended the session.
    const element = page().querySelector("rsauthnz-account");
    element.remove();
    await fetch("/sign-out", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    page().body.append(element);
    await until(() => find("sign-in", "Sign in with a passkey"), "sign-in of the page");
    equal(find("account", "Make a new code"), undefined);
    await signIn();
  },

  async CLI() {
    const code = await run("cli", MARKUP);
    await open("/cli");
    await fill("cli", "Code", "BBBB-BBBB");
    await press("cli", "Review the request");
    await shows("cli", "No request has this code.");
    await fill("cli", "Code", code);
    await press("cli", "Review the request");
    await shows("cli", `A program with the name ${MARKUP} asks to act for you`);
    await check();
    await press("cli", "Approve");
    await shows("cli", `Approved. Go back to ${MARKUP}.`);
    equal(await run("cli/finish"), "connected to alice");
    await open(`/cli?code=${await run("cli", "other")}`);
    await press("cli", "Deny");
    await shows("cli", "Denied.");
    // A CLI on this computer gets the browser back.
    device.answers["/cli/approve"] = () => new Response('{"redirect":"/run/callback?code=once"}');
    await open(`/cli?code=${await run("cli", "local")}`);
    await press("cli", "Approve");
    equal(await answered("code"), "once");
    device.answers = {};
    await open("/settings");
    await until(() => find("account", `Disconnect: ${MARKUP}`), "CLI of the account");
    await check();
    await press("account", `Disconnect: ${MARKUP}`);
    await until(() => !find("account", /^Disconnect: /), "end of the CLI");
  },

  async agent() {
    await open((await enroll("other")).verification_uri_complete);
    await press("agent", "Deny");
    await shows("agent", "Denied.");
    const deadline = Math.floor(Date.now() / 1000) + 86400;
    const { user_code, device_code, verification_uri_complete } =
      await enroll(MARKUP, { reason: MARKUP, deadline, permissions: [ORDERS] });
    await open(verification_uri_complete);
    // The agent asks for no budget, and the page has one.
    await fill("agent", "Limit for 7 days, in EUR", "45");
    await fill("agent", "Access", "ask");
    await check();
    await press("agent", "Approve");
    await shows("agent", `Approved. Go back to ${MARKUP}.`);
    equal((await json("program/agents/finish", { user_code, device_code })).recovery, undefined);
    await open("/");
    await shows("agents", "At most 45.00 EUR for 7 days");
    await shows("agents", "0.00 EUR spent");
    equal(sentence(MARKUP), "It can do nothing without asking you.");
  },

  async "page with views"() {
    await open("/settings");
    const asked = [];
    for (const euros of [1, 2, 3]) asked.push(new URL((await order(`view ${euros}`, euros * 100)).page, origin).search);
    const element = page().createElement("rsauthnz-approval");
    give(element, "query", asked[0]);
    // The page learns of each request when its card shows, and shows the next one as soon as it knows the decision.
    const cards = [];
    element.addEventListener("reviewed", () => cards.push(plain(root("approval").querySelector("dl"))));
    element.addEventListener("approved", () => give(element, "query", asked[1]), { once: true });
    page().body.append(element);
    await shows("approval", "1.00 EUR");
    await press("approval", "Approve with a passkey");
    await shows("approval", "2.00 EUR");
    equal(plain(root("approval")).includes("Approved."), false);
    // The person selects another request, and no button of the earlier one stays.
    give(element, "query", asked[2]);
    equal(find("approval", "Approve with a passkey"), undefined);
    await shows("approval", "3.00 EUR");
    equal(cards.map((card) => card.split("Price")[1]).join(), "1.00 EUR,2.00 EUR,3.00 EUR");
    await press("approval", "Approve with a passkey");
    give(element, "query", asked[1]);
    await press("approval", "Approve with a passkey");
    // The browser shows a page again that it kept. A view with no component keeps what the person wrote.
    let loads = 0;
    const { navigation, PageTransitionEvent } = frame.contentWindow;
    navigation.addEventListener("navigate", (event) => {
      event.preventDefault();
      loads++;
    });
    const kept = () => frame.contentWindow.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true }));
    page().body.replaceChildren();
    kept();
    give(element, "query", "?");
    page().body.append(element);
    await shows("approval", "Nothing waits for you.");
    equal(loads, 0);
    // Another person can have the session now, so a view with a component loads again. Safari starts the load later.
    kept();
    await until(() => loads, "load of a kept page");
  },

  async approval() {
    // The person opens the link of the agent with no session, and signs in to another account first.
    const alice = device.passkey;
    await open("/settings");
    await press("sign-in", "Sign out");
    await open((await order("1", 500)).page);
    device.passkey = 2;
    await press("approval", "Sign in with a passkey");
    await shows("approval", "This request ended, or it is for another account.");
    await check();
    await press("approval", "Sign out");
    device.passkey = alice;
    await press("approval", "Sign in with a passkey");
    await shows("approval", `Your agent ${MARKUP} asks for this:`);
    equal([...root("approval").querySelectorAll("dl > div")].map((row) => [...row.children].map(plain).join("=")).join(),
      `Article=${MARKUP},Price=5.00 EUR`);
    await check();
    await press("approval", "Approve with a passkey");
    await shows("approval", "Approved.");
    equal(JSON.stringify(await order("1", 500)), "{}");
    await order("2", 700);
    await press("approval", "Show what waits");
    await shows("approval", "Price7.00 EUR");
    await check();
    await press("approval", "Order");
    await until(() => find("approval", "Deny"), "review");
    await check();
    // The agent gets the reason as the person sees it: "é" in one form, and the two emoji with no joiner.
    await press("approval", "Deny with a reason");
    await fill("approval", "Reason for the agent", "Not for Jose\u0301 \u{1F468}\u200D\u{1F469}");
    await press("approval", "Deny with this reason");
    await shows("approval", "Denied.");
    const { recovery, reason } = await order("2", 700);
    equal(`${recovery}: ${reason}`, "refuse: Not for Jos\u00E9 \u{1F468}\u{1F469}");
    await open("/approve?instance=AAAA");
    await shows("approval", "This request ended, or it is for another account.");
  },

  async pairing() {
    await open("/");
    // A rule asks for each order, so the page offers no order without a question.
    await configure({ permissions: [{ ...ORDERS, approval: true }] });
    await shows("pairing", "It can do nothing without asking you.");
    equal(root("pairing").querySelector("select").textContent, "Do not allowAsk me each time");
    await open("/");
    await press("pairing", "Change its first access");
    // One thousand, or 1 with three places: the form refuses it, and shows it in the part that the person closed.
    await fill("pairing", "Limit for 7 days, in EUR", "1,000");
    await press("pairing", "Change its first access");
    await press("pairing", "Make a pairing code");
    equal(root("pairing").querySelector("code"), null);
    await fill("pairing", "Limit for 7 days, in EUR", "40");
    // The budget starts one time in 7 days, and 5 times in 30 days.
    await fill("pairing", "End of the access", 7 * 86400);
    equal(/[\d.]+ EUR/.exec(live("pairing"))[0], "40.00 EUR");
    await fill("pairing", "End of the access", 30 * 86400);
    equal(/[\d.]+ EUR/.exec(live("pairing"))[0], "200.00 EUR");
    await press("pairing", "Make a pairing code");
    const code = await secret("pairing");
    ({ agent } = await json("program/agents/pair", { code, key: await run("agent"), name: "paired" }));
    equal(JSON.stringify(await order("3", 1000)), "{}");
    await open("/");
    await shows("agents", "10.00 EUR spent");
    equal(/[\d.]+ EUR/.exec(sentence("paired"))[0], "190.00 EUR");
    await press("agents", "Change: paired");
    await fill("agents", "Limit for 7 days, in EUR", "30.00");
    // The form says before the change what the server says after it. The change keeps what the agent spent.
    const after = live("agents");
    equal(/[\d.]+ EUR/.exec(after)[0], "140.00 EUR");
    await press("agents", "Give this access: paired");
    await until(() => sentence("paired") === after, after);
    await press("agents", "End the access: paired");
    await until(() => sentence("paired") === "It has no access.", "end of the access");
  },

  async "request of an agent"() {
    // A budget that starts in the second of an earlier one of the agent also has what that one spent.
    await run("clock", "1");
    await json(`ask?${agent}`, MARKUP);
    await open("/");
    await until(() => find("approval", "paired asks for access"), "request");
    await check();
    await press("approval", "paired asks for access");
    await until(() => find("approval", "Approve"), "review");
    await check();
    await press("approval", "Approve");
    await shows("approval", "Approved.");
    equal(JSON.stringify(await order("4", 1000)), "{}");
    await open((await json(`ask?${agent}`, "again")).page);
    await until(() => find("approval", "Deny"), "review");
    // The card has what the agent can do now, and what it can do after the approval.
    equal(plain(root("approval")).match(/at most [\d.]+ EUR/g).join(), "at most 40.00 EUR,at most 40.00 EUR");
    await press("approval", "Deny");
    await shows("approval", "Denied.");
  },

  async consent() {
    const query = new URLSearchParams({
      response_type: "code", client_id: "journeys", redirect_uri: `${location.origin}/run/callback`, state: "s",
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", code_challenge_method: "S256",
      resource: "https://orders.example/", scope: "orders",
    });
    await open(`/oauth/authorize?${query}`);
    await shows("consent", "<b>Assistant</b> asks for access");
    await check();
    await press("consent", "Allow");
    await answered("code");
    await open(`/oauth/authorize?${query}`);
    await press("consent", "Deny");
    equal(await answered("error"), "access_denied");
    await open("/");
    await shows("agents", "<b>Assistant</b>");
    await check();
  },

  async words() {
    // Also a permission with no budget, and a budget with no period.
    const calls = { resource: "web:calls", action: "web:call", budget: { unit: "web:call", limit: 3 } };
    for (const [address, part, text] of [["/settings", "account", "Recovery code"], ["/", "agents", "Agents"],
      ["/", "activity", "Activity"], ["/proof", "proof", "File of the proof"]]) {
      await open(address);
      await configure({ permissions: [ORDERS, calls], words: new Proxy({}, { get: (_, text) => `[${text}]` }) });
      await shows(part, `[${text}]`);
      const texts = all("h2, p, button, summary, label, dt, .facts span, .rights div").map((node) => plain(node).trim());
      equal(texts.filter((text) => text && !text.startsWith("[")).join(), "");
    }
    await open("/");
  },

  async activity() {
    const first = (part) => plain(root(part).querySelector("summary > span"));
    await until(() => first("activity") === "Gave access to <b>Assistant</b>", "newest change");
    equal(root("activity").querySelectorAll("li").length, 5);
    await press("activity", "Show more");
    await press("activity", /^Approved: Order, 5.00 EUR /);
    await press("activity", /^Save a proof: Approved: Order, 5.00 EUR /);
    await shows("activity", `Anyone can check this file at ${location.origin}/proof.`);
    equal(root("activity").querySelectorAll("details[open]").length, 1);
    const proof = await device.file.text();
    equal(proof.slice(0, proof.indexOf("Browser")),
      `Approved: Order, 5.00 EUR\n\nAccount: alice\nArticle:\n> ${MARKUP}\nPrice: 5.00 EUR\nAgent: ${MARKUP}\n`);
    await check();
    // A reader with no account gets the file. A person wrote another price above the lines that count.
    await open("/settings");
    await press("sign-in", "Sign out");
    await open("/proof");
    await select("proof", proof.replace("5.00", "1.00").replace("Price: 5.00", "Price: 1.00"));
    await shows("proof", "alice approved exactly this with a passkey:");
    equal(plain(root("proof").querySelector(".card")), `OrderArticle${MARKUP}Price5.00 EUR`);
    await check();
    // Nothing of the first file stays after one with another signed letter.
    await select("proof", proof.replace(/(PROOF-----\n.{99})(.)/s, (_, start, letter) => start + (letter === "A" ? "B" : "A")));
    await shows("proof", "This site did not sign this file, or a person changed it.");
    equal(root("proof").querySelector(".card"), null);
    // A large file is no proof, and it stays on the device.
    device.answers["/activity/check"] = () => { throw Error("The page sent the file."); };
    await select("proof", "");
    await shows("proof", "The answer was lost.");
    await select("proof", " ".repeat(65537));
    await shows("proof", "This site did not sign this file, or a person changed it.");
    device.answers = {};
    await signIn();
    await open("/");
  },

  async "stop of all agents"() {
    await press("agents", `Change: ${MARKUP}`);
    await press("agents", `Remove the agent: ${MARKUP}`);
    await hides("agents", MARKUP);
    await press("agents", "Stop all agents");
    await press("agents", "Stop all agents", "button");
    await shows("agents", "You have no agents.");
    await press("activity", "Show more");
    await shows("activity", "Stopped all agents");
    // Each change of this person has a title.
    equal(/rsauthnz:\S+/.exec(plain(root("activity")))?.[0], undefined);
  },

  async "lost answers"() {
    await open("/settings");
    device.answers["/recovery-code"] = () => { throw new TypeError("no answer"); };
    await press("account", "Make a new code");
    await shows("account", "The answer was lost. This page shows the current state.");
    device.answers = { "/account": () => new Response("{}", { status: 503 }) };
    await open("/settings");
    await shows("sign-in", "The site is busy. Try again in a moment.");
    equal(all("button").length, 1);
    device.answers = {};
    await press("sign-in", "Try again");
    await shows("account", "Recovery code");
  },

  async providers() {
    const alice = device.passkey;
    const offer = () => configure({ providers: { "https://id.example": "Example" } });
    const start = async (address) => {
      await open(address);
      await offer();
    };
    // The browser comes back from the provider with `answer`, and opens the page `address`. After a refusal, the page of
    // the callback has a text and a link to the page. This gives the text.
    const back = async (address, answer = { code: "once" }) => {
      const query = new URLSearchParams({ ...answer, state: await answered("state") });
      frame.contentWindow.location.assign(`/provider/callback/example?${query}`);
      let said;
      await until(() => {
        const link = page().querySelector("body > a");
        if (link) said = plain(page().body);
        link?.click();
        const { configure, location: { pathname, search } } = frame.contentWindow;
        return configure && pathname + search === address;
      }, `page ${address}`);
      await offer();
      return said;
    };
    await start("/settings");
    await press("account", "Link Example");
    await answered("state");
    // The page gave the address of another site.
    sessionStorage.setItem("rsauthnz.next", "https://evil.example/");
    await back("/");
    await start("/settings");
    await until(() => find("account", "Unlink: Example"), "link of the account");
    await check();
    await press("account", "Unlink: Example");
    await until(() => find("account", "Link Example"), "end of the link");
    await press("sign-in", "Sign out");
    // A person with no account selects the sign-in.
    await press("sign-in", "Sign in with Example");
    equal(await back("/settings"), "No account here has this sign-in. Return to the site to make an account.");
    await start("/settings?next=/recover");
    await check();
    await fill("sign-in", "Name of a new account", "carol");
    await press("sign-in", "Make an account with Example");
    await back("/recover");
    await shows("recovery", "Signed in as carol.");
    // The account has no passkey, and the sign-in at this provider permits only the first one.
    await run("clock", "300");
    await start("/settings");
    await press("account", "Make a new code");
    await shows("account", "Add a passkey, and then make this change.");
    await press("account", "Add a passkey", "[role=status] button");
    await shows("account", "Sign in again, and then make this change.");
    await press("account", "Sign in with Example");
    await back("/settings");
    await press("account", "Add a passkey");
    await until(() => find("account", /^Change: /), "passkey of the account");
    await press("account", "Make a new code");
    await secret("account");
    // The session ends while the page is open.
    await run("clock", "4000");
    device.passkey = "NotAllowedError";
    await press("account", "Make a new code");
    await shows("account", "Sign in to continue.");
    await until(() => find("sign-in", "Sign in with Example"), "sign-in of the page");
    // The person opens the link of a program with no session, and still gets its review.
    const review = `/cli?code=${await run("cli", "other")}`;
    await start(review);
    await press("cli", "Sign in with Example");
    await back(review, { error: "access_denied" });
    await press("cli", "Sign in with Example");
    await back(review);
    await shows("cli", "A program with the name other asks to act for you");
    await open("/settings#place");
    await press("sign-in", "Sign out");
    // FedCM opens no page of the provider, so the browser loads this page again.
    await offer();
    frame.contentWindow.IdentityCredential ??= class {};
    device.answers["/provider/fedcm/options"] = () => new Response("{}");
    device.answers["/provider/fedcm/finish"] = () => new Response("{}");
    device.passkey = "NetworkError";
    await press("sign-in", "Sign in with Example");
    await shows("sign-in", "The provider did not sign you in. You can try again.");
    device.passkey = alice;
    await press("sign-in", "Sign in with Example");
    device.answers = {};
    await signIn();
  },

  async "export and erasure"() {
    await press("account", "Export");
    equal(JSON.parse(await device.file.text()).displayName, MARKUP);
    await press("account", "Erase the account", "summary");
    await fill("account", "Name", "bob", "details");
    await press("account", "Erase the account", "button");
    await shows("account", "This is not the name of the account.");
    await fill("account", "Name", "alice", "details");
    await press("account", "Erase the account", "button");
    await shows("account", "The site erased the account.");
  },

  async cards() {
    await signIn(2);
    device.answers["/approvals/review"] = () => new Response(reviews.kinds);
    await open("/approve?instance=kinds");
    await configure({ timeZone: "UTC" });
    await shows("approval", "UTC");
    report.push(...card(root("approval")));
    await check();
    // The file of a decision has each of these values as text, with the same form in each browser.
    device.answers["/activity"] = () => new Response(activity);
    device.answers["/activity/proof"] = () => new Response('{"proof":"The signed lines"}');
    await open("/");
    await configure({ timeZone: "UTC" });
    await press("activity", /^Denied: Payment/);
    await press("activity", /^Save a proof: Denied: Payment/);
    const file = (await device.file.text()).replace(location.origin, "");
    report.push(...file.split("\n").map((line) => `file: ${line}`.trim()));
    for (const name of ["number", "choice", "time", "kind"]) {
      device.answers["/approvals/review"] = () => new Response(reviews[name]);
      await open(`/approve?instance=${name}`);
      await shows("approval", "This page cannot show the request.");
      equal(all("section, dl").length, 0);
      equal(find("approval", /^(Approve|Deny)/), undefined);
      // The console of the page has the cause.
      equal(device.errors.splice(0).length, 1);
    }
  },
};

// The card of each kind: its title, each label with the HTML of its value, the status, and the buttons.
function card(root) {
  const section = root.querySelector("section");
  const title = section.querySelector("h2").textContent;
  const lines = [`card: ${title}`];
  let text = title;
  for (const { children: [label, value] } of section.querySelectorAll("dl > div")) {
    lines.push(`card: ${label.textContent} = ${value.innerHTML.replaceAll("\n", "\\n").replaceAll("\t", "\\t")}`);
    // The page shows each line of a text on a line of its own.
    const quote = value.querySelector("q");
    equal(quote?.innerText, quote?.textContent);
    text += label.textContent + value.textContent;
  }
  equal(section.textContent, text);
  const titles = [...root.querySelectorAll("section")].map((card) =>
    root.getElementById(card.getAttribute("aria-labelledby")).textContent);
  lines.push(`card: ${titles.join(", ")}, each labelled by its own title`);
  lines.push(`card: ${plain(root.querySelector("section:last-of-type + p"))}`);
  lines.push(`card: ${[...root.querySelectorAll("button")].map(plain).join(", ")}`);
  return lines;
}

const worker = new Promise((resolve) => {
  const worker = new Worker("worker.js");
  worker.onmessage = (event) => resolve(event.data);
  worker.onerror = (event) => {
    event.preventDefault();
    resolve(`worker error: ${event.message}\n`);
  };
});

const report = [];
let now = "policy: an inline script and eval do not run";
try {
  let evaluated = false;
  try {
    evaluated = eval("true");
  } catch {}
  equal(globalThis.inline || evaluated, false);
  report.push(`${now}: ok`);
  for (const [name, steps] of Object.entries(journeys)) {
    now = name;
    await steps();
    await check();
    report.push(`${name}: ok`);
  }
  const events = Map.groupBy([...device.events].sort(), (event) => event.split(" ")[0]);
  for (const [element, names] of events) {
    report.push(`events of ${element}: ${names.map((name) => name.split(" ")[1]).join(", ")}`);
  }
  for (const [name, steps] of cases) {
    now = name;
    await steps();
    report.push(`${name}: ok`);
  }
} catch (error) {
  report.push(`${now}: FAIL ${error.message}`);
}
fetch("/run/report", { method: "POST", body: `${navigator.userAgent}\n${await worker}${report.join("\n")}\n` });
