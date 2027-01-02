// The components of rsauthnz: one element for each journey of a person, with no dependency and no build step. The guide
// "Show a journey with a component" gives each element, its attributes, and its events.
//
// Each text goes into a text node, never into markup. Each component shows the state of the server, and loads it again
// after each action.
import {
  account, activate, activity, addPasskey, agentApprove, agentDecline, agentRequest, agents, approvalApprove,
  approvalDeny, approvalReview, approvals, approveClient, authorization, change, cliApprove, cliDecline, cliRequest,
  denyClient, eraseAccount, exportAccount, grant, invite, linkProvider, pairingCode, Problem, providerLinks,
  providerSignIn, providerSignUp, read, recover, recoveryCode, removePasskey, renameAccount, renamePasskey, revoke,
  revokeAgent, revokeGrant, session, sessions, signalAccepted, signalRenamed, signIn, signOut, signUp, unlinkProvider,
} from "./rsauthnz.js";

const site = { permissions: [], providers: {}, signUp: true, words: {} };

/** Sets what each component of the page uses:
 * - `permissions`: the access that a person can give to an agent, `[{ resource, action, budget }]`.
 * - `providers`: the name of each identity provider by its issuer, `{ "https://accounts.google.com": "Google" }`.
 * - `signUp`: `false` when only an invitation makes an account.
 * - `timeZone`: the IANA zone of each time. The default is the zone of the device.
 * - `words`: your words for an English text of a component or for an identifier, such as `{ "Sign out": "Abmelden",
 *   "app:notes.read": "Read your notes" }`. Keep each `{name}` of a text. */
export function configure(settings) {
  Object.assign(site, settings);
  refresh();
}

// A constructed style sheet, which a Content Security Policy with no inline style admits. The font and the color come
// from the page, and `light-dark` follows its `color-scheme`.
const STYLE = new CSSStyleSheet();
STYLE.replaceSync(`
:host {
  display: block;
  container-type: inline-size;
  margin-block: 2.5em;
  --accent: var(--rsauthnz-accent, light-dark(#1f3f9e, #b3c5ff));
  --accent-text: var(--rsauthnz-accent-text, light-dark(#fff, #0b1b4d));
  --danger: var(--rsauthnz-danger, light-dark(#a3201a, #ffb4ab));
  --line: var(--rsauthnz-line, light-dark(#767676, #8e8e8e));
  --radius: var(--rsauthnz-radius, 0.5em);
  /* The second text, and a line or a surface that no person must see to use the page. */
  --quiet: color-mix(in srgb, currentColor 72%, transparent);
  --rule: color-mix(in srgb, currentColor 16%, transparent);
  --surface: color-mix(in srgb, currentColor 5%, transparent);
}
h2, h3 { line-height: 1.3; margin: 0 0 0.75em }
h2 { font-size: 1.25em }
h3 { font-size: 1.1em; margin: 0 }
h2, h3, p { text-wrap: pretty }
section + section { margin-block-start: 2.5em }
ul { list-style: none; margin: 0 0 1em; padding: 0 }
p, dl, form, details, fieldset, label { margin: 1em 0 }
li {
  display: flex; flex-wrap: wrap; gap: 0.25em 1.5em; align-items: center;
  padding-block: 1em; border-block-end: 1px solid var(--rule);
}
li > * { flex: 1 0 100%; min-inline-size: 0; margin: 0 }
li > :first-child { flex: 1 1 12em }
li > .actions { flex: none; margin: 0 }
dt, .quiet { color: var(--quiet) }
dd { margin: 0 }
dl > div + div { margin-block-start: 0.75em }
.quiet { font-size: 0.9em }
/* Each fact is a short text of its own. */
.facts { display: flex; flex-wrap: wrap; gap: 0 1.25em }
/* An open part takes the line, and its summary stays in its place. */
.part { display: flex; flex-wrap: wrap; gap: 0.5em 1.5em; align-items: center }
.part > * { margin: 0 }
.part > details[open] { flex: 1 0 100% }
/* The words of an agent are in pencil, with each space. What the person does is in ink, the accent. */
q {
  display: block; color: var(--quiet); border-inline-start: 0.2em solid var(--line); padding-inline-start: 0.75em;
  white-space: pre-wrap; tab-size: 4; unicode-bidi: plaintext;
}
/* Only what waits for a decision is a card. */
.card { display: block; padding: 1.25em; border: 0; border-radius: var(--radius); background: var(--surface) }
.card > * { margin-block: 1em }
.card > :first-child { margin-block-start: 0 }
.card + .card { margin-block-start: 1em }
.card > :last-child { margin-block-end: 0 }
/* The most that an agent can do with no question to the person, and each amount that the person approves. */
.most, .amount { line-height: 1.35; font-weight: 600; text-wrap: balance }
.most { font-size: 1.25em }
.all, .amount { font-size: 1.5em }
/* The controls below the sentence keep their place while the person writes an amount. */
.live:has(+ .actions) { min-block-size: 3.4em }
.most, .amount, .facts { font-variant-numeric: tabular-nums }
.spent { block-size: 0.375em; margin-block: 0.5em; border-radius: 1em; background: var(--rule); overflow: hidden }
.spent > div { block-size: 100%; background: var(--accent) }
.rights > li > :first-child { font-weight: 500 }
/* Each change is a line that opens. */
.log > li { padding-block: 0.25em }
.log summary { inline-size: auto }
.log summary > .quiet { display: block; margin-inline-start: 1.1em }
h2, h3, strong, p, dd, code, legend, .facts, .rights, [role=status] { overflow-wrap: anywhere }
dd code, li code { word-break: break-all }
fieldset { min-inline-size: 0; padding: 0; border: 0 }
legend { padding: 0; font-weight: 600 }
label { display: block }
input, select { display: block; box-sizing: border-box; inline-size: 100%; max-inline-size: 24em; margin-block-start: 0.25em }
input, select, button {
  font: inherit; color: inherit; background: transparent; padding: 0.5em 0.9em; min-block-size: 2.75em;
  border: 1px solid var(--line); border-radius: var(--radius);
}
/* The browsers draw three forms of a select, so this one has its own arrow. */
select { appearance: none; padding-inline-end: 2.5em; text-overflow: ellipsis }
label:has(> select) { position: relative; max-inline-size: 24em }
label:has(> select)::after {
  content: ""; position: absolute; inset-block-end: 1.25em; inset-inline-end: 1.1em; inline-size: 0.45em;
  block-size: 0.45em; border: solid; border-width: 0 0.12em 0.12em 0; rotate: 45deg; pointer-events: none;
}
option { color: CanvasText; background: Canvas }
button { cursor: pointer }
.actions { display: flex; flex-wrap: wrap; gap: 0.5em; margin-block: 1em }
button.main { background: var(--accent); color: var(--accent-text); border-color: var(--accent) }
button.danger { color: var(--danger); border-color: var(--danger) }
[aria-busy=true] button { cursor: progress }
summary { inline-size: fit-content; padding-block: 0.5em; cursor: pointer }
summary h2 { display: inline; margin: 0 }
a { color: var(--accent) }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px }
/* A text that has the focus, because no control is there. */
div:focus-visible { outline: none }
[hidden] { display: none }
.door { max-inline-size: 24em }
.door > :first-child { margin-block-start: 0 }
.door button { inline-size: 100% }
@container (max-width: 28em) {
  .actions > button, .part > button { flex: 1 1 auto }
}
@container (min-width: 28em) {
  dl > div, .rights > li { display: grid; grid-template-columns: minmax(7em, 1fr) 3fr; gap: 1.5em; align-items: baseline }
  .rights > li { grid-template-columns: 2fr 3fr }
  .log summary > .quiet { float: inline-end; margin: 0 }
}
/* What it is, and what it means. */
@container (min-width: 38em) {
  .agent, :host(:is(rsauthnz-account, rsauthnz-invite)) section {
    display: grid; grid-template-columns: 1fr 3fr; gap: 1.5em; align-items: baseline;
  }
  .agent > div > :first-child, section > div > :first-child { margin-block-start: 0 }
}
/* The status line stays in view, and \`say\` keeps the control with the focus above it. */
[role=status] { position: sticky; inset-block-end: 0; margin: 0 }
[role=status]:not(:empty) {
  padding: 0.75em 1em; color: CanvasText; background: Canvas; border: 1px solid var(--line); border-radius: var(--radius);
}
[role=status] code { display: block; margin-block: 0.5em; user-select: all }
a, button, input, select, summary { scroll-margin-block: 1em calc(1em + var(--covered, 0px)) }
`);

// The words of the page for `text`. With `values`, the nodes of the text, where each value keeps its own direction.
const word = (text) => site.words[text] ?? text;
const t = (text, values) => values
  ? word(text).split(/\{(\w+)\}/).map((part, at) => at % 2 ? el("bdi", {}, String(values[part])) : part)
  : word(text);

// The language of the page, and the forms of its numbers and times. Each time is in Unix seconds.
const lang = () => document.documentElement.lang || undefined;
const when = (seconds, options) =>
  new Intl.DateTimeFormat(lang(), { timeZone: site.timeZone, ...options }).format(new Date(seconds * 1000));
const MINUTE = {
  year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZoneName: "short",
};
const time = (seconds) => when(seconds, MINUTE);
// The time of a sentence: its day, and its minute when it is near.
const near = (seconds) => seconds * 1000 - Date.now() > 2 * 86400000 ? when(seconds, { dateStyle: "long" }) : time(seconds);
// The server keeps the last use of a passkey as the start of its day in UTC.
const day = (seconds) => when(seconds, { dateStyle: "medium", timeZone: "UTC" });
// The number and the unit of a length in seconds, in the largest unit with no rest.
const UNITS = [["day", 86400], ["hour", 3600], ["minute", 60], ["second", 1]];
const span = (seconds) => {
  const [unit, size] = UNITS.find(([, size]) => seconds % size === 0);
  return [seconds / size, unit];
};
const lasting = (seconds) => {
  const [count, unit] = span(seconds);
  return new Intl.NumberFormat(lang(), { style: "unit", unit, unitDisplay: "long" }).format(count);
};

// An element `tag`. A string of `children` becomes a text node, never markup.
function el(tag, properties, ...children) {
  const node = Object.assign(document.createElement(tag), properties);
  node.append(...children.flat(Infinity).filter(Boolean));
  return node;
}

const note = (...text) => el("p", {}, ...text);
const textOf = (...nodes) => note(...nodes).textContent;
const quiet = (...text) => el("p", { className: "quiet" }, ...text);
const section = (title, ...nodes) => el("section", {}, el("h2", {}, title), el("div", {}, ...nodes));
const more = (title, ...nodes) => el("details", {}, el("summary", {}, title), ...nodes);
const list = (items, className = "") => items.length > 0 && el("ul", { role: "list", className }, ...items);
const actions = (...buttons) => el("div", { className: "actions" }, ...buttons);
const digest = (fingerprint) => fingerprint && el("code", {}, fingerprint);
const field = (label, properties) => el("label", {}, label, el("input", properties));
// Each row has a name, a value, and for a value that needs one, its style.
const facts = (...rows) => {
  const shown = rows.filter(([, value]) => value);
  return shown.length > 0 && el("dl", {}, shown
    .map(([name, value, className = ""]) => el("div", {}, el("dt", {}, name), el("dd", { className }, value))));
};

// The short texts of `facts` in one line.
const line = (facts) => el("div", { className: "quiet facts" },
  facts.filter(Boolean).flatMap((fact) => [" ", el("span", {}, fact)]));

// An item of a list: its name with its facts, and its nodes. Each control names the item to a screen reader.
function item(name, facts, ...nodes) {
  const node = el("li", {}, el("div", {}, el("h3", {}, name), facts.some(Boolean) && line(facts)), ...nodes);
  for (const control of node.querySelectorAll("button, summary")) {
    control.ariaLabel = `${control.textContent}: ${name}`;
  }
  return node;
}

function choice(label, options, value) {
  const node = el("select", {}, ...options.map(([value, text]) => el("option", { value }, text)));
  node.value = value;
  return el("label", {}, label, node);
}

// A secret that the page shows one time, and a button that copies it.
function secret(text) {
  const copy = el("button", { type: "button" }, t("Copy"));
  copy.onclick = async () => {
    await navigator.clipboard.writeText(text);
    copy.textContent = t("Copied");
  };
  return [el("code", {}, text), navigator.clipboard && copy];
}

// Gives the person the file `name` with the text `text`.
function save(name, text, type) {
  const href = URL.createObjectURL(new Blob([text], { type }));
  el("a", { href, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(href), 60000);
}

const NAME = {
  name: "name", required: true, maxLength: 254, autocapitalize: "none", autocomplete: "off", spellcheck: false,
};

// What the status line says after a failure, by the type or the recovery of its `Problem`, or the name of its
// `DOMException`. FedCM gives the last two.
const STOPPED = "The passkey request stopped. You can try again.";
const REFUSED = "The provider did not sign you in. You can try again.";
const FAILED = {
  "name-taken": "Another account has this name. Select another name.",
  "no-account": "No account here has this sign-in. Make an account first.",
  restart: "The request did not finish. Try again.",
  check: "The answer was lost. This page shows the current state. Check it before you try again.",
  verify: "Sign in to continue.",
  forget: "You removed this passkey from the account. Sign in with another passkey.",
  AbortError: STOPPED,
  NotAllowedError: STOPPED,
  NotSupportedError: "This browser or password manager does not support the request.",
  InvalidStateError: "Your password manager has a passkey of this account already.",
  NetworkError: REFUSED,
  IdentityCredentialError: REFUSED,
};

// The name of the problem type of `error`.
const problem = ({ type }) => type?.split("#")[1];

// The refusal of a review that the server does not find. Only its program can start another one.
const ended = (error) => error.recovery === "restart" && error.status ? new Problem("refuse", error.status) : error;

// The page stays busy until the browser opens the next one.
const away = (opened) => Promise.resolve(opened).then(() => new Promise(() => {}));

// The components of the page, the one read of the account that they share until the next action, and the last failure
// of a load. The first component shows a failure that they share.
const shown = new Set();
let person;
let told;
const who = () => person ??= [...shown].some((element) => element instanceof Account) ? account() : session();

function refresh() {
  person = undefined;
  return Promise.all([...shown].map((element) => element.load()));
}

// A page from the back and forward cache can show the state of another session.
addEventListener("pageshow", ({ persisted }) => persisted && shown.size && location.reload());

/** The base of each component. `show(me)` gives the nodes of the current state, and `run` makes one change. React and Vue
 * set a member in place of an attribute with its name, so no member has the name of an attribute.
 * Events: `failed` (`detail`: the error), and `signedin` and `signedout` after a change of the session.
 * States for a style sheet: `:state(signed-in)` or `:state(signed-out)`. */
class Component extends HTMLElement {
  static observedAttributes = ["query"];

  /** The query of the request that a review shows. */
  search;
  #body = el("div", { tabIndex: -1 });
  #status = el("div", { tabIndex: -1 });
  // The height of the status line.
  #height = new CSSStyleSheet();
  #states = this.attachInternals().states;
  #turn;
  #owner;
  #busy = false;
  #waits = false;
  #autofill;

  connectedCallback() {
    if (!this.shadowRoot) {
      this.#status.setAttribute("role", "status");
      const root = this.attachShadow({ mode: "open" });
      root.adoptedStyleSheets = [STYLE, this.#height];
      root.append(this.#body, this.#status);
      // Safari leaves a control under the status line when this key moves the focus to it.
      root.addEventListener("keyup", ({ key }) => key === "Tab" && this.#reveal());
    }
    shown.add(this);
    this.#start();
  }

  attributeChangedCallback() {
    this.#start();
  }

  disconnectedCallback() {
    shown.delete(this);
    this.#autofill?.abort();
  }

  // Shows the request of the attribute `query`, or of the page, and nothing of an earlier one. An action ends first. All
  // components load, because a page can add this one after the state changed.
  #start() {
    this.#waits = this.#busy;
    if (this.#busy || !shown.has(this)) return;
    this.search = this.getAttribute("query") ?? location.search;
    delete this.show;
    this.#put([]);
    this.say();
    refresh();
  }

  /** Shows the current state. The last call wins. */
  async load() {
    const turn = this.#turn = {};
    // At the first load, the module defines each element of the page first, and the page can call `configure`.
    await null;
    if (turn !== this.#turn) return;
    let nodes = [];
    let failure;
    try {
      const me = await who();
      // A secret of the status line is for one person.
      if (me?.userId !== this.#owner) this.say();
      this.#owner = me?.userId;
      this.#states.clear();
      this.#states.add(me ? "signed-in" : "signed-out");
      nodes = me || this.open ? await this.show(me) : this.#door();
    } catch (error) {
      failure = error;
    }
    if (turn !== this.#turn) return;
    this.#put(nodes);
    if (nodes.asked) this.emit("reviewed", nodes.asked);
    if (!failure || failure === told) return;
    told = failure;
    const cause = this.refusal ? ended(failure) : failure;
    this.fail(cause);
    // Another account of the person can have the request of a review.
    const next = cause.recovery !== "refuse" || cause.status === 503 ? this.button(t("Try again"), () => "")
      : this.refusal && this.leave();
    if (next) this.#status.append(" ", next);
  }

  // Shows `nodes`. The focus stays at the control in the same place, or at the nodes when they have none. It never goes back
  // to the start of the page.
  #put(nodes) {
    const controls = () => [...this.#body.querySelectorAll("a, button, input, select, summary")];
    const { activeElement } = this.shadowRoot;
    const at = Math.max(controls().indexOf(activeElement), 0);
    this.#body.replaceChildren(...nodes.filter(Boolean));
    if (activeElement) {
      const next = controls()[Math.min(at, controls().length - 1)];
      const rest = this.#body.firstChild ? this.#body : this.#status;
      (next?.closest("details:not([open])")?.firstElementChild ?? next ?? rest).focus();
      // Safari moves the page while the nodes change.
      this.#reveal();
    }
    this.#offer();
  }

  /** Runs one action of the person, and then loads each component again. The status line shows the text or the nodes
   * that the action gives, or "Done." after a change that gives none. `refusal` is the text for a refusal of the
   * server. */
  async run(action, refusal) {
    if (this.#busy) return;
    this.#busy = true;
    this.#body.ariaBusy = "true";
    this.#autofill?.abort();
    this.say();
    try {
      const said = await this.#confirmed(action);
      await refresh();
      // A failure of the load stays in view, after the result of the action.
      const failed = [...this.#status.childNodes];
      this.say(typeof said === "string" || Array.isArray(said) ? said : t("Done."), failed.length && " ", failed);
    } catch (error) {
      this.fail(error, refusal);
      // After a lost answer, only the server knows the state. A review can end while the person reads it.
      if (error.recovery === "check" || (this.refusal && error.status)) await refresh();
      else this.#offer();
    }
    this.#body.ariaBusy = "false";
    this.#busy = false;
    if (this.#waits) this.#start();
  }

  // A change that needs a recent sign-in: the same person signs in, and the change runs one more time.
  async #confirmed(action) {
    try {
      return await action();
    } catch (error) {
      const me = error.recovery === "verify" && await who();
      if (!me) throw error;
      const now = await account();
      // A person with no passkey signs in at a provider. When that sign-in verifies no person, it permits only a passkey.
      if (now?.passkeys.length === 0) {
        return problem(error) === "passkey-required"
          ? [t("Add a passkey, and then make this change."), " ", this.passkey()]
          : [t("Sign in again, and then make this change."), " ", this.#providers()];
      }
      this.say(t("Confirm this change with your passkey."));
      // With no session, the page shows its sign-in after a stop.
      const confirmed = await signIn().catch((error) => { if (now) throw error; });
      if (!confirmed) return t(FAILED.verify);
      this.say();
      person = undefined;
      if ((await who())?.userId !== me.userId) return t("You signed in to another account. Nothing changed.");
      return action();
    }
  }

  say(...nodes) {
    // The focus outlives a control of the line.
    if (this.#status.contains(this.shadowRoot.activeElement)) this.#status.focus();
    this.#status.replaceChildren(...nodes.flat(Infinity).filter(Boolean));
    this.#height.replaceSync(`:host { --covered: ${this.#status.offsetHeight}px }`);
    this.#reveal();
  }

  // Scrolls the control with the focus into view, above the status line.
  #reveal() {
    this.shadowRoot.activeElement?.scrollIntoView({ block: "nearest" });
  }

  fail(error, refusal = this.refusal ?? "The site refused this request.") {
    const { name, recovery, status } = error;
    const text = status === 503 ? "The site is busy. Try again in a moment."
      : FAILED[problem(error)] ?? (recovery === "refuse" ? refusal : FAILED[recovery ?? name]);
    this.say(t(text ?? (error instanceof DOMException ? STOPPED : "This page cannot show the request.")));
    this.emit("failed", error);
    // No text names this failure, so the developer gets it.
    if (!text) reportError(error);
  }

  emit(name, detail) {
    this.dispatchEvent(new CustomEvent(name, { bubbles: true, composed: true, detail }));
  }

  /** Ends a review: the component shows only `said`. */
  end(event, ...said) {
    this.show = () => [];
    this.emit(event);
    return said;
  }

  button(text, action, { kind = "", refusal } = {}) {
    return el("button", { type: "button", className: kind, onclick: () => this.run(action, refusal) }, text);
  }

  /** Adds a passkey to the account. */
  passkey() {
    return this.button(t("Add a passkey"), () => addPasskey());
  }

  /** A form whose `action` takes its values and the value of its button. `others` are more buttons. */
  form(text, nodes, action, { kind = "", refusal, others = [] } = {}) {
    const onsubmit = (event) => {
      event.preventDefault();
      const [values, button] = [Object.fromEntries(new FormData(form)), event.submitter?.value];
      this.run(() => action(values, button), refusal);
    };
    const form = el("form", { onsubmit }, nodes, actions(el("button", { className: kind }, text), ...others));
    return form;
  }

  // The sign-in, which one component of the page shows to a signed-out person.
  #door() {
    const elements = [...shown];
    const first = elements.find((element) => element instanceof SignIn) ?? elements.find((element) => !element.open);
    if (first !== this) return [];
    if (!globalThis.PublicKeyCredential) return [note(t("Open this site over HTTPS, in a browser that has passkeys."))];
    const providers = Object.entries(site.providers);
    const entry = async () => {
      await signIn();
      return this.enter();
    };
    const create = async ({ name }, issuer) => {
      if (issuer) return away(providerSignUp(issuer, name, this.#next));
      await signUp(name);
      return this.first();
    };
    return [el("div", { className: "door" },
      actions(this.button(t("Sign in with a passkey"), entry, {
        kind: "main", refusal: "This passkey opens no account here. Use another passkey, or recover the account.",
      }), ...this.#providers(this.#next)),
      site.signUp && this.form(t("Make an account"), [
        field(t("Name of a new account"), { ...NAME, autocomplete: "username webauthn" }),
      ], create, {
        refusal: "The site made no account. If your password manager has a new passkey, sign in with it.",
        others: providers.map(([issuer, name]) =>
          el("button", { value: issuer }, t("Make an account with {name}", { name }))),
      }),
      more(t("I lost my passkeys"), this.recovery()),
    )];
  }

  // The sign-in at each provider. The browser then opens `next`, or this page again.
  #providers(next) {
    return Object.entries(site.providers).map(([issuer, name]) =>
      this.button(t("Sign in with {name}", { name }), () => away(providerSignIn(issuer, next))));
  }

  // Offers a passkey in the autofill of the name of a new account, until the next action.
  #offer() {
    this.#autofill?.abort();
    if (!this.#body.querySelector("[autocomplete~=webauthn]")) return;
    const { signal } = this.#autofill = new AbortController();
    signIn({ conditional: true, signal }).then(
      (answer) => answer && this.run(() => this.enter()),
      (error) => signal.aborted || this.fail(error, "This passkey opens no account here."),
    );
  }

  /** The first sign-in of a new account. */
  first() {
    return signIn().then(() => this.enter(), () => t("Your account is ready. Sign in with its passkey."));
  }

  /** After a sign-in: gives the password manager the current names and passkeys. */
  async arrive() {
    const me = await account();
    if (!me) return me;
    const credentialIds = me.passkeys.map(({ id }) => id);
    await Promise.allSettled([signalRenamed(me), signalAccepted({ ...me, credentialIds })]);
    this.emit("signedin", me);
    return me;
  }

  /** The page after a sign-in: `?next=` of this page, or the attribute `next`. Only a page of this site counts. */
  get #next() {
    const given = new URLSearchParams(location.search).get("next") ?? this.getAttribute("next");
    const next = given && URL.parse(given, location.href)?.href;
    return next?.startsWith(`${location.origin}/`) ? next : undefined;
  }

  /** After a sign-in: opens the next page. */
  async enter() {
    if (!await this.arrive()) {
      return t(location.protocol === "http:"
        ? "The site accepted your passkey. Open the site over HTTPS, so that your browser can keep you signed in."
        : "The site accepted your passkey, but your browser keeps no cookie of this site.");
    }
    const next = this.#next;
    if (!next) return "";
    location.assign(next);
    // An address with a fragment can be a place of this page, which then stays.
    return next.includes("#") && next === location.href ? "" : away();
  }

  /** The form of a recovery. */
  recovery() {
    return this.form(t("Recover the account"), [
      field(t("Name of the account"), { ...NAME, autocomplete: "username" }),
      field(t("Recovery code"), { ...NAME, name: "code" }),
    ], async ({ name, code }) => {
      await recover(name, code);
      await this.arrive();
      const next = await recoveryCode().catch(() => undefined);
      return [
        t("Your other passkeys, sessions, and CLIs ended. Your agents keep their access, so check them."), " ",
        next ? [t("Keep this new recovery code. The page shows it one time:"), secret(next)]
          : t("Make a new recovery code."),
      ];
    }, { refusal: "The name or the code is wrong, or the code ended." });
  }

  /** The person who is signed in, and the end of the session. */
  present({ displayName }) {
    return [el("div", { className: "part" }, note(t("Signed in as {name}.", { name: displayName })), this.leave())];
  }

  leave() {
    return this.button(t("Sign out"), async () => {
      await signOut();
      this.emit("signedout");
      return "";
    });
  }
}

/** `<rsauthnz-sign-in>`: the sign-in, the sign-up, and the recovery, or the person who is signed in. The attribute
 * `next` is the page after the sign-in, and `?next=` of the page goes before it. */
class SignIn extends Component {
  show(me) {
    return this.present(me);
  }
}

/** `<rsauthnz-recovery>`: the recovery of an account with a recovery code. */
class Recovery extends Component {
  open = true;

  show(me) {
    return me ? this.present(me) : [this.recovery()];
  }
}

/** `<rsauthnz-invitation>`: makes the account of the invitation after `#` in the address. It has the attribute
 * `next`. */
class Invitation extends Component {
  open = true;

  show(me) {
    const given = location.hash.slice(1);
    if (me && !given) return this.present(me);
    const entry = given ? [] : [field(t("Invitation"), { ...NAME, name: "invitation", maxLength: 1024 })];
    return [this.form(t("Make your passkey"), entry, async ({ invitation = given }) => {
      await activate(invitation);
      history.replaceState(history.state, "", location.pathname + location.search);
      this.open = false;
      return this.first();
    }, { kind: "main", refusal: "This invitation ended, or a person used it. Ask for a new one." })];
  }
}

/** `<rsauthnz-invite>`: makes an invitation. The attribute `page` is the path of the page with
 * `<rsauthnz-invitation>`. The default is `/join`. */
class Invite extends Component {
  show() {
    const entry = field(t("Name of the new account"), NAME);
    return [section(t("Invite a person"), this.form(t("Invite"), [entry], async ({ name }) => {
      const page = new URL(this.getAttribute("page") ?? "/join", location.href);
      page.hash = await invite(name);
      return [t("Send this link to {name}. It works one time, for 24 hours:", { name }), secret(page.href)];
    }, { refusal: "The site makes no invitation for this name, or you cannot invite." }))];
  }
}

const LAST = "Your last way to sign in stays.";

/** `<rsauthnz-account>`: the names, passkeys, sessions, recovery code, CLIs, providers, and data of the account. */
class Account extends Component {
  async show(me) {
    const providers = Object.keys(site.providers);
    const [all, clis, links] = await Promise.all([
      me.next ? sessions() : me.sessions, read("/clis"), providers.length ? providerLinks() : [],
    ]);
    const names = me.passkeys.map((key) => key.name || key.provider || `${key.client}, ${day(key.created)}`);
    // Two passkeys with one name differ by their time.
    const added = (key, at) => (names.filter((name) => name === names[at]).length > 1 ? time : day)(key.created);
    const refusal = "The site does not accept this name.";
    return [
      section(t("Names"), this.form(t("Save the names"), [
        field(t("Name"), { ...NAME, value: me.name, autocomplete: "username" }),
        field(t("Name that others see"), {
          name: "displayName", value: me.displayName, required: true, maxLength: 256, autocomplete: "name",
        }),
      ], ({ name, displayName }) => renameAccount(name, displayName), { refusal })),
      section(t("Passkeys"),
        me.passkeys.length === 1 && !me.passkeys[0].synced
          && note(t("Your one passkey is on one device. Add another passkey, or make a recovery code.")),
        me.retired.length > 0 && note(
          t("This site no longer accepts {algorithms}.", { algorithms: me.retired.join(", ") }), " ",
          t("Add a passkey that signs in, or make a recovery code."),
        ),
        list(me.passkeys.map((key, at) => item(names[at], [
          key.synced ? t("Synced") : t("On one device"),
          t("Added {time}", { time: added(key, at) }),
          t("Last use {time}", { time: day(key.used) }),
          key.retired && t("No longer signs in"),
        ], more(t("Change"),
          this.form(t("Rename"), [
            field(t("New name"), { name: "name", value: key.name, required: true, autocomplete: "off" }),
          ], ({ name }) => renamePasskey(key.id, name), { refusal }),
          note(t("A removed passkey signs in no more. The sessions that it opened stay open.")),
          this.button(t("Remove"), () => removePasskey(key.id), { kind: "danger", refusal: LAST }))))),
        this.passkey()),
      section(t("Sessions"), list(all.map((open) => item(open.client, [
        open.current && t("This browser"),
        t("Signed in {time}", { time: time(open.started) }),
        t("Last use {time}", { time: time(open.used) }),
      ], actions(open.current ? this.leave() : this.button(t("End"), () => revoke(open.key))))))),
      section(t("Recovery code"),
        note(t("The code opens your account after you lose your passkeys. A new code ends the earlier one.")),
        this.button(t("Make a new code"), async () => [
          t("Keep this code apart from your devices. The page shows it one time:"), secret(await recoveryCode()),
        ])),
      clis?.clis.length > 0 && section(t("CLIs"), list(clis.clis.map(({ serial, name, fingerprint, expires }) =>
        item(name, [t("Until {time}", { time: time(expires) })],
          actions(this.button(t("Disconnect"), () => change("/clis/disconnect", { serial }))),
          more(t("Key"), digest(fingerprint)))))),
      providers.length > 0 && section(t("Sign-in providers"),
        list(links.map((link) => item(site.providers[link.issuer] ?? link.issuer, [],
          actions(this.button(t("Unlink"), () => unlinkProvider(link), { refusal: LAST }))))),
        actions(providers.filter((issuer) => !links.some((link) => link.issuer === issuer)).map((issuer) =>
          this.button(t("Link {name}", { name: site.providers[issuer] }), () => away(linkProvider(issuer)))))),
      section(t("Your data"),
        this.button(t("Export"), async () =>
          save("account.json", JSON.stringify(await exportAccount(), null, 2), "application/json")),
        more(t("Erase the account"), this.form(t("Erase the account"), [
          note(t("This ends the account for good, with its passkeys, sessions, CLIs, and agents."), " ",
            t("To continue, type {name}.", { name: me.name })),
          field(t("Name"), NAME),
        ], async ({ name }) => {
          const open = await eraseAccount(name);
          this.emit("signedout");
          return [t("The site erased the account."), " ", pending(open)];
        }, { kind: "danger", refusal: "This is not the name of the account." }))),
    ];
  }
}

// What an operation with an open hold can still do after a revocation.
const pending = ({ until }) =>
  until && t("An operation that started before can still complete until {time}.", { time: time(until) });

// The decimal places of a budget unit: a currency has its own, and each other unit counts its smallest step.
const currency = (unit) => unit.startsWith("iso4217:") && unit.slice("iso4217:".length);
const places = (unit) => currency(unit) && new Intl.NumberFormat("en", { style: "currency", currency: currency(unit) })
  .resolvedOptions().maximumFractionDigits || 0;
const unitName = (unit) => word(unit) === unit && currency(unit) || word(unit);
// The number and its unit stay in one line.
const amount = (steps, unit) => `${decimal(String(steps), places(unit))}\u00a0${unitName(unit)}`;

const same = (one, other) => one.resource === other.resource && one.action === other.action;
// The words of an action and of its resource. An empty word leaves one out.
const named = ({ action, resource }) => [word(action), word(resource)].filter(Boolean).join(", ");
// The permission `wanted` of a request, with the budget that the page has for it when the request has none.
const capped = (wanted) =>
  ({ ...wanted, budget: wanted.budget ?? site.permissions.find((other) => same(other, wanted))?.budget });
// The one permission of `offered`, which starts as given. The person selects each of more.
const single = (offered) => offered.length === 1 ? offered : [];
// A threshold of zero is below each cost, so it asks for each operation too.
const asks = ({ approval, budget }) => approval || budget?.threshold === 0;
const now = () => Math.floor(Date.now() / 1000);

// The most that `permissions` give until `deadline` with no question to the person: the calculation of `grant::alone` in
// the server, for values that the person edits. A budget with the unit and the period of the grant `held` keeps its
// window. A sum can be above the numbers of JavaScript. An amount that is not complete gives nothing.
function alone(permissions, deadline, held) {
  const [most, unlimited] = [{}, []];
  for (const permission of permissions) {
    const { budget } = permission;
    if (asks(permission)) continue;
    if (!budget) {
      unlimited.push(permission);
      continue;
    }
    const { limit, unit, period } = budget;
    if (!(limit > 0)) return undefined;
    const earlier = held?.permissions.find((one) => same(one, permission))?.budget;
    const kept = earlier?.unit === unit && (earlier.period ?? 0) === (period ?? 0);
    const { start, sum } = kept ? held.spent.find((one) => same(one, permission)) : { start: now(), sum: 0 };
    // A rest of less than a minute before the deadline is a part of the last window.
    const later = period ? Math.max(Math.floor((deadline - 60 - start) / period), 0) : 0;
    most[unit] = (most[unit] ?? 0n) + BigInt(Math.max(limit - sum, 0)) + BigInt(limit) * BigInt(later);
  }
  return { most, unlimited };
}

// The sentences of what an agent can do with no question to the person, from `alone` of a grant.
function said({ most, unlimited }, deadline) {
  const time = near(deadline);
  const texts = Object.entries(most).map(([unit, steps]) => t(currency(unit)
    ? "Without asking you, it can spend at most {amount} until {time}."
    : "Without asking you, it can use at most {amount} until {time}.", { amount: amount(steps, unit), time }));
  if (unlimited.length) {
    texts.push(t("Without asking you and with no limit, until {time}: {access}.",
      { access: unlimited.map(named).join("; "), time }));
  }
  return texts.length ? texts : [t("It can do nothing without asking you.")];
}
const largest = (texts, className = "most") => texts.map((text) => el("p", { className }, text));

// The controls that give access: a choice for each permission of `offered`, with its budget, the end, and the sentence of
// what they give. `given` has the permissions that start as given. `until` is the end that the request names or that the
// grant has. `latest` is the latest end. With `needed`, the person must give something. `held` is the grant that the new
// one replaces. `read()` gives the terms of the grant.
function access(offered, given, { until, latest = Infinity, needed = true, held } = {}) {
  if (!offered.length) return { nodes: [], read: () => ({ permissions: [] }) };
  const rows = offered.map((permission) => {
    const start = given.find((other) => same(permission, other));
    const { unit, limit, period, threshold } = (start ?? permission).budget ?? {};
    const digits = unit && places(unit);
    // A number field changes its value when the person scrolls, so an amount is a text in the form of the language. Its
    // pattern refuses zero, and more digits than a number holds.
    const form = (value) => decimal(String(value), digits, { useGrouping: false, numberingSystem: "latn" });
    const point = digits && form(0).at(-1 - digits);
    const steps = (label, value, required) => field(label, {
      inputMode: "decimal", autocomplete: "off", required, value: value ? form(value) : "",
      pattern: `(?!0*[${point}]?0*$)[0-9]{1,${15 - digits}}${digits ? `([${point}][0-9]{1,${digits}})?` : ""}`,
      title: textOf(t("Write an amount such as {amount}.", { amount: form(limit) })),
    });
    const name = named(permission);
    // The rules of the site can ask for each operation, also when the person does not.
    const always = site.permissions.find((other) => same(other, permission))?.approval;
    const mode = choice(unit ? t("Access") : name,
      [["", t("Do not allow")], ...always ? [] : [["allow", t("Allow")]], ["ask", t("Ask me each time")]],
      start ? always || asks(start) ? "ask" : "allow" : "");
    const values = unit && { unit: unitName(unit), time: period && lasting(period) };
    const most = unit && steps(t(period ? "Limit for {time}, in {unit}" : "Limit, in {unit}", values), limit, true);
    const over = unit && steps(t("Ask me for more than this, in {unit}", values), threshold, false);
    const number = ({ control: { validity, value } }) => {
      const [whole, part = ""] = value.split(point);
      return value && validity.valid ? Number(whole + part.padEnd(digits, "0")) : undefined;
    };
    const { control } = mode;
    return {
      control,
      node: unit ? el("fieldset", {}, el("legend", {}, name), mode, most, over) : mode,
      // The approval of each operation leaves no threshold.
      adjust() {
        if (!unit) return;
        most.hidden = most.control.disabled = !control.value;
        over.hidden = over.control.disabled = control.value !== "allow";
      },
      read: () => control.value ? [{
        resource: permission.resource, action: permission.action, approval: control.value === "ask",
        budget: unit && { unit, limit: number(most), period, threshold: over.hidden ? undefined : number(over) },
      }] : [],
    };
  });
  const ends = [1 / 24, 0.5, 1, 7, 30, 90, 365].map((days) => days * 86400)
    .filter((seconds) => now() + seconds < latest);
  const relative = new Intl.RelativeTimeFormat(lang());
  const end = choice(t("End of the access"), [
    ...until ? [["", time(until)]] : [], ...ends.map((seconds) => [seconds, relative.format(...span(seconds))]),
  ], until ? "" : 30 * 86400);
  const read = () => ({
    permissions: rows.flatMap((row) => row.read()),
    deadline: end.control.value ? now() + Number(end.control.value) : until,
  });
  const sentence = el("div", { className: "live", ariaLive: "polite" });
  const adjust = () => {
    for (const row of rows) row.adjust();
    const { permissions, deadline } = read();
    rows[0].control.setCustomValidity(needed && !permissions.length ? t("Select the access that you give.") : "");
    const given = alone(permissions, deadline, held);
    sentence.replaceChildren(...given ? largest(said(given, deadline)) : []);
  };
  adjust();
  return { nodes: [el("div", { oninput: adjust }, rows.map((row) => row.node), end), sentence], read };
}

// The terms of an optional first grant: none when the person gives nothing.
const optional = (terms) => terms.permissions.length ? terms : undefined;

const ROUTES = {
  loopback: "Approved on its computer",
  workload: "Approved as a workload",
  pairing: "Paired with your code",
  code: "Approved with the code that it showed",
  client: "An OAuth client",
  child: "Enrolled by another agent",
};

// The rule of `permission` in the grant `held`, and what its current window spent.
function right(permission, held) {
  const { budget } = permission;
  const rules = [asks(permission) ? t("Asks you each time") : !budget && t("No limit")];
  const state = [];
  if (budget) {
    const { limit, period, threshold } = budget;
    const { sum, end } = held.spent.find((spent) => same(spent, permission));
    const steps = (count) => amount(count, budget.unit);
    const bar = el("div");
    bar.style.inlineSize = `${100 * sum / limit}%`;
    rules.push(period ? t("At most {limit} for {time}", { limit: steps(limit), time: lasting(period) })
      : t("At most {limit}", { limit: steps(limit) }),
    threshold && t("Asks you for more than {limit}", { limit: steps(threshold) }));
    state.push(el("div", { className: "spent" }, bar), line([
      t("{amount} spent", { amount: steps(sum) }), end < held.deadline && t("Starts again {time}", { time: near(end) }),
    ]));
  }
  return el("li", {}, el("div", {}, named(permission)),
    el("div", {}, rules.filter(Boolean).map((rule) => el("div", {}, rule)), state));
}

/** `<rsauthnz-agents>`: the agents of the person, what each one can do with no question to the person, the change and the
 * end of its access, and one stop for all of them. */
class Agents extends Component {
  async show() {
    const all = await agents();
    if (!all.length) return [section(t("Agents"), note(t("You have no agents.")))];
    const danger = { kind: "danger" };
    return [section(t("Agents"), all.length > 1 && together(all), list(all.map((agent) => {
      const { grant: held } = agent;
      const given = held?.permissions ?? [];
      // The grant of a child never changes.
      const offered = held?.parent ? []
        : given.concat(site.permissions.filter((other) => !given.some((one) => same(one, other))));
      const terms = access(offered, given, { until: held?.deadline, held });
      const parent = held?.parent && nameOf(held.parent, all);
      const entry = item(agent.name, [
        agent.workload && t("{subject} from {issuer}", agent.workload),
        // The server keeps the start of the five minutes of the use, which can be before the grant.
        held && (held.lastUse ? t("Last use {time}", { time: time(Math.max(held.lastUse, held.issued)) })
          : t("Not used yet")),
      ], el("div", {},
        largest(parent ? [t("It acts within the access of {name} until {time}.", { name: parent, time: near(held.deadline) })]
          : held ? said(held.alone, held.deadline) : [t("It has no access.")]),
        list(given.map((permission) => right(permission, held)), "rights"),
        el("div", { className: "part" },
          more(t("Change"),
            offered.length > 0 && this.form(t("Give this access"), terms.nodes,
              () => grant(agent.agent, { ...terms.read(), allowance: held?.allowance }),
              { refusal: "You cannot give this access." }),
            facts(
              [t("Key"), digest(agent.fingerprint)],
              [t("Connection"), t(ROUTES[agent.route] ?? agent.route)],
              [t("Added"), time(agent.created)],
              [t("Agents that it can enroll"), held?.allowance && String(held.allowance.children)],
            ),
            actions(this.button(t("Remove the agent"), async () => pending(await revokeAgent(agent.agent)), danger))),
          held && this.button(t("End the access"), async () => pending(await revokeGrant(agent.agent)))),
      ));
      entry.className = "agent";
      return entry;
    })),
    more(t("Stop all agents"),
      note(t("This ends each agent and its access at once. Use it when you do not know which agent is safe.")),
      actions(this.button(t("Stop all agents"), async () => pending(await change("/agents/stop")), danger))))];
  }
}

// What the agents of `all` can do together. A child charges the budgets of its parent.
function together(all) {
  const own = all.filter(({ grant }) => grant?.alone);
  const most = {};
  for (const { grant: { alone } } of own) {
    for (const [unit, steps] of Object.entries(alone.most)) most[unit] = (most[unit] ?? 0n) + BigInt(steps);
  }
  const until = near(Math.max(...own.map(({ grant }) => grant.deadline)));
  const free = own.filter(({ grant }) => grant.alone.unlimited.length).map(({ name }) => name);
  return largest([
    ...Object.entries(most).map(([unit, steps]) => t("Your agents together: at most {amount} until {time}.",
      { amount: amount(steps, unit), time: until })),
    free.length > 0 && t("With no limit: {names}.", { names: free.join(", ") }),
  ].filter(Boolean), "most all");
}

/** `<rsauthnz-pairing>`: makes the code that pairs one agent, with its first access. */
class Pairing extends Component {
  show() {
    const terms = access(site.permissions, single(site.permissions), { needed: false });
    const [controls, sentence] = terms.nodes;
    const part = controls && more(t("Change its first access"), controls);
    // The browser shows a wrong amount only in an open part, and Safari only in one that was open before.
    part?.addEventListener("invalid", ({ target }) => {
      if (part.open) return;
      part.open = true;
      setTimeout(() => target.reportValidity());
    }, true);
    return [section(t("Pair an agent"), this.form(t("Make a pairing code"), [sentence, part], async () => [
      t("Give this code only to your own agent. It works one time, for 10 minutes:"),
      secret(await pairingCode(optional(terms.read()))),
    ], { refusal: "You cannot give this access." }))];
  }
}

// The review of a user code. `calls` has the request, the approval, and the denial.
class Review extends Component {
  refusal = "No request has this code. After 5 wrong codes, or after 10 minutes, start again.";

  async show() {
    const code = new URLSearchParams(this.search).get("code");
    const [request, approve, deny] = this.calls;
    const entry = this.form(t("Review the request"), [
      field(t("Code"), { ...NAME, name: "code", value: code, maxLength: 16, autocapitalize: "characters" }),
    ], ({ code }) => {
      this.search = `?${new URLSearchParams({ code: code.trim() })}`;
      return "";
    });
    if (!code) return [entry];
    let asked;
    try {
      asked = await request(code);
    } catch (error) {
      // A wrong code counts, so the component sends it one time.
      this.search = "";
      this.fail(ended(error));
      return [entry];
    }
    const { name } = asked;
    if (asked.approved) return [note(t("This request has its approval. Go back to {name}.", { name }))];
    // The request of a CLI names no grant. An agent that asks for no access can get some now.
    const { grant: wanted } = asked;
    const deadline = wanted?.deadline;
    const permissions = wanted?.permissions.map(capped) ?? (wanted === null ? site.permissions : []);
    const terms = access(permissions, wanted ? permissions : [], { until: deadline, latest: deadline, needed: false });
    return Object.assign([
      el("h2", {}, t("A program with the name {name} asks to act for you", { name })),
      facts(
        [t("Verified workload"), asked.workload && t("{subject} from {issuer}", asked.workload)],
        [t("Your account"), asked.account],
        [t("Key: compare it with the key that the program shows"), el("code", {}, asked.fingerprint)],
        [t("Time of the request"), asked.created && time(asked.created)],
        [t("Reason"), wanted && el("q", {}, wanted.reason)],
      ),
      !asked.workload && note(t(asked.loopback
        ? "The program is on this computer. After the approval, the browser returns to it."
        : "The program is on another device. An approval lets it act for you. Deny it if you did not start it.")),
      this.form(t("Approve"), terms.nodes, async () => {
        const { redirect } = await approve(code, asked.accountId, optional(terms.read()));
        const said = this.end("approved", t("Approved. Go back to {name}.", { name }));
        return redirect ? away(location.assign(redirect)) : said;
      }, {
        others: [this.button(t("Deny"), async () => {
          await deny(code);
          return this.end("denied", t("Denied."));
        })],
      }),
    ], { asked });
  }
}

/** `<rsauthnz-cli>`: the review of the CLI of the code in `?code=`, or of a code that the person types. Events:
 * `reviewed`, `approved`, and `denied`. */
class Cli extends Review {
  calls = [cliRequest, cliApprove, cliDecline];
}

/** `<rsauthnz-agent>`: the same review for an agent, with its first access. */
class Agent extends Review {
  calls = [agentRequest, agentApprove, agentDecline];
}

/** `<rsauthnz-consent>`: the consent of an OAuth client. It has the same events. */
class Consent extends Component {
  refusal = "This request ended, or you cannot give this access.";

  async show() {
    const { client, resource, requested, redirect } = await authorization(this.search);
    if (redirect) return [];
    // A scope of OAuth names no resource, so the person selects one that the page offers.
    const choices = requested.map((wanted) =>
      wanted.resource ? [capped(wanted)] : site.permissions.filter(({ action }) => action === wanted.action));
    const terms = access(choices.flat(), choices.flatMap(single));
    // The browser goes back to the client with each decision.
    const deny = this.button(t("Deny"), () => away(denyClient(this.search).then(() => this.emit("denied"))));
    return Object.assign([
      el("h2", {}, t("{name} asks for access", { name: client.name })),
      facts(
        [t("Address of the client"), el("strong", {}, client.described ?? t("This site knows the client"))],
        [t("Service"), resource],
      ),
      ...terms.nodes.length ? [this.form(t("Allow"), terms.nodes,
        () => away(approveClient(terms.read(), this.search).then(() => this.emit("approved"))), { others: [deny] })]
        : [note(t("You have no access that this client can use.")), actions(deny)],
    ], { asked: { client, resource, requested } });
  }
}

// The name of the agent with the identity `agent` in `all`.
const nameOf = (agent, all) => all.find((one) => one.agent === agent)?.name ?? agent;

// A time with its seconds and the name of its zone, so that the card shows the exact value.
const EXACT = { ...MINUTE, month: "long", second: "2-digit" };

/** `<rsauthnz-approval>`: the operations of `?instance=` with one approval by a passkey, or the grant request of
 * `?request=`. With neither, the list of what waits. A card shows each field with its label and its exact value. With a
 * value that its kind cannot show, there is no card and no button. The attribute `page` is the path of the page of a
 * review, for a list on another page, which shows nothing when nothing waits. It has the same events. */
class Approval extends Component {
  refusal = "This request ended, or it is for another account.";

  async show() {
    const query = new URLSearchParams(this.search);
    if (query.has("instance")) return this.#operations();
    if (query.has("request")) return this.#request(query.get("request"));
    const [{ approvals: operations, requests }, all] = await Promise.all([approvals(), agents()]);
    const waiting = [
      ...operations.map(({ instance, agent, operation, expires }) => [`?instance=${instance}`,
        exact(operation.title, ANY), [[t("Agent"), nameOf(agent, all)], ...rows(operation)], expires]),
      ...requests.map(({ request, name, reason, expires }) => [`?request=${request}`,
        t("{name} asks for access", { name }), [[t("Reason"), el("q", {}, reason)]], expires]),
    ];
    const page = this.getAttribute("page");
    if (!waiting.length) return page ? [] : [note(t("Nothing waits for you."))];
    return [section(t("Waiting for you"), list(waiting.map(([query, title, fields, expires]) =>
      el("li", { className: "card" }, el("h3", {}, el("a", { href: (page ?? "") + query }, title)), facts(...fields),
        quiet(t("Until {time}", { time: time(expires) }))))))];
  }

  #decided(event, text) {
    return this.end(event, text, " ", el("a", { href: "?" }, t("Show what waits")));
  }

  // The button that denies with `send`, and the closed part that denies with a reason.
  #deny(send) {
    const deny = async ({ reason } = {}) => {
      // The agent gets what the person sees, so a character that shows nothing goes, such as the joiner of a family emoji.
      await send(reason?.replace(/[\p{C}\p{DI}\u2028\u2029\u2800]/gu, "").normalize());
      return this.#decided("denied", t("Denied."));
    };
    // The server takes 512 bytes, and each unit of this length has 3 at most.
    const reason = { name: "reason", required: true, maxLength: 170, autocomplete: "off" };
    return [this.button(t("Deny"), deny), more(t("Deny with a reason"),
      this.form(t("Deny with this reason"), [field(t("Reason for the agent"), reason)], deny))];
  }

  async #operations() {
    const [review, all] = await Promise.all([approvalReview(this.search), agents()]);
    // Each card is complete before it reaches the page, and the button approves only this review.
    const cards = review.operations.map(({ operation }, at) => card(operation, `card-${at}`));
    const quoted = cards.some((card) => card.querySelector("q"));
    const ends = t("This request ends at {time}.", { time: when(review.expires, EXACT) });
    const name = nameOf(review.agent, all);
    const [deny, reasoned] = this.#deny((reason) => approvalDeny(review, { reason }));
    return Object.assign([
      note(t("Your agent {name} asks for this:", { name })), ...cards,
      quiet(ends, quoted && ` ${t("The agent wrote each text in quotes.")}`),
      actions(this.button(t("Approve with a passkey"), async () => {
        // An instance that ended before the approval gets none.
        const [count, total] = [(await approvalApprove(review)).instances.length, cards.length];
        return this.#decided("approved", count === total ? t("Approved.")
          : t("Approved {count} of {total}. The others ended.", { count, total }));
      }), deny),
      reasoned,
    ], { asked: review });
  }

  async #request(request) {
    const [asked, all] = await Promise.all([change("/grant-requests/review", { request }), agents()]);
    const { name, reason, deadline, allowance, permissions } = asked;
    // The new grant replaces the current one.
    const { grant: held } = all.find(({ agent }) => agent === asked.agent) ?? {};
    const given = asked.held.map(capped);
    const terms = access(given, given, { until: deadline, latest: deadline, held });
    const missing = permissions.filter((wanted) => !given.some((one) => same(one, wanted))).map(named);
    const [deny, reasoned] = this.#deny((reason) => change("/grant-requests/deny", { request, reason }));
    return Object.assign([
      el("h2", {}, t("{name} asks for access", { name })),
      facts(
        [t("Reason"), el("q", {}, reason)],
        [t("Access now"), held?.alone && said(held.alone, held.deadline).map((text) => el("div", {}, text))],
        [t("You do not have this access, so you cannot give it"), missing.join("; ")],
      ),
      allowance
        && note(t("The agent can give this access to {count} agents of its own.", { count: allowance.children })),
      this.form(t("Approve"), terms.nodes, async () => {
        await change("/grant-requests/approve", { request, ...terms.read() });
        return this.#decided("approved", t("Approved."));
      }, { others: [deny] }),
      reasoned,
    ], { asked });
  }
}

// The title of each change of the activity, by its action.
const CHANGES = {
  "passkey.sign-in": "Signed in with a passkey",
  "oidc.sign-in": "Signed in with a provider",
  "oidc.logout": "Signed out at the provider",
  "session.revoke": "Ended a session",
  "session.reuse": "A session ended after a use of its old cookie",
  "passkey.register": "Added a passkey",
  "passkey.remove": "Removed a passkey",
  "invitation.activate": "Made the account with an invitation",
  "oidc.sign-up": "Made the account with a provider",
  "oidc.link": "Linked a provider",
  "oidc.unlink": "Unlinked a provider",
  "recovery.issue": "Made a recovery code",
  "recovery.use": "Recovered the account",
  "cli.bind": "Connected a CLI",
  "cli.disconnect": "Disconnected a CLI",
  "agent.enroll": "Connected {name}",
  "agent.pair": "Paired {name}",
  "agent.workload": "Approved the workload {name}",
  "agent.child": "Another agent enrolled {name}",
  "agent.rotate": "{name} has a new key",
  "agent.web-key": "{name} has a new key",
  "agent.revoke": "Removed {name}",
  "agent.child.end": "{name} ended",
  "agent.stop": "Stopped all agents",
  "bridge.approve": "Gave access to {name}",
  "bridge.token": "Connected {name}",
  "bridge.reuse": "{name} ended after two parties used its token",
  "grant.issue": "Gave access to {name}",
  "grant.change": "Changed the access of {name}",
  "grant.revoke": "Ended the access of {name}",
  "approval.approve": "Approved: {title}",
  "approval.deny": "Denied: {title}",
};

// The title of a change of the activity, and what the site says about it. An action with no title here shows its name.
function changed({ action, time, client, agent, name, decision }) {
  const { operation, reason } = decision ?? {};
  const by = { name: name ?? agent };
  // The line of a payment has its amount.
  const paid = operation?.fields.find((field) => field.kind === "amount" && !absent(field));
  const title = operation ? [exact(operation.title, ANY), ...paid ? value(paid) : []].join(", ")
    : textOf(t("a request of {name}", by));
  return [t(CHANGES[action.replace(/^rsauthnz:|\.possible-clone$/g, "")] ?? action, { ...by, title }), [
    [t("Reason"), reason],
    [t("Agent"), by.name],
    [t("Browser"), client],
    [t("Time"), when(time, EXACT)],
    [t("Warning"), action.endsWith(".possible-clone") && t("The passkey can be a copy.")],
  ]];
}

/** `<rsauthnz-activity>`: each change of the access of the account, the newest first, with what the person decided about
 * an agent. The person saves a proof of a change as a file. The attribute `page` is the path of the page with
 * `<rsauthnz-proof>`. The default is `/proof`. */
class Activity extends Component {
  #count = 5;
  #opened = new Set();

  async show({ name }) {
    const changes = [];
    let next;
    do {
      const page = await activity(next);
      changes.push(...page?.activity ?? []);
      next = page?.next;
    } while (next && changes.length <= this.#count);
    return [section(t("Activity"), list(changes.slice(0, this.#count).map((one) => this.#line(one, name)), "log"),
      changes.length > this.#count && this.button(t("Show more"), () => {
        this.#count += 50;
        return "";
      }))];
  }

  // A change of the account `name`, which stays open when the component loads again.
  #line(one, name) {
    const { key, decision } = one;
    const [text, rest] = changed(one);
    const title = el("span", {}, text);
    const shown = facts(...decision ? rows(decision.operation) : [], ...rest);
    const button = this.button(t("Save a proof"), async () => {
      const { proof } = await change("/activity/proof", { key });
      const { href } = new URL(this.getAttribute("page") ?? "/proof", location.href);
      const where = textOf(t("Anyone can check this file at {page}.", { page: href }));
      const lines = [title.textContent, "", `${t("Account")}: ${name}`, ...[...shown.children].map(written), "",
        `${t("The site signed only the lines below.")} ${where}`, "", proof];
      save(`proof-${new Date(one.time * 1000).toISOString().slice(0, 10)}.txt`, lines.join("\n"), "text/plain");
      return where;
    });
    const at = when(one.time, { dateStyle: "medium", timeStyle: "short" });
    const line = more([title, " ", el("span", { className: "quiet" }, at)], shown, actions(button));
    button.ariaLabel = `${button.textContent}: ${line.firstChild.textContent}`;
    line.open = this.#opened.has(key);
    line.ontoggle = () => this.#opened[line.open ? "add" : "delete"](key);
    return el("li", {}, line);
  }
}

// The text of a row of `facts`. Each line of an agent starts with a mark, so it looks like no other line.
function written({ children: [name, value] }) {
  const quote = value.querySelector("q");
  return quote ? `${name.textContent}:\n> ${quote.textContent.replaceAll("\n", "\n> ")}`
    : `${name.textContent}: ${value.innerText.replaceAll("\n", ", ")}`;
}

// Who decided what the card shows.
const SIGNED = { approved: "{name} approved exactly this with a passkey:", denied: "{name} denied this:" };

/** `<rsauthnz-proof>`: checks the file of a proof, and shows only what this site signed. It needs no session. */
class Proof extends Component {
  open = true;
  refusal = "This site did not sign this file, or a person changed it.";

  show() {
    const file = field(t("File of the proof"), { type: "file", accept: "text/plain" });
    file.control.onchange = () => this.run(async () => {
      // Nothing of an earlier file stays.
      delete this.show;
      const [given] = file.control.files;
      if (!given) return "";
      // The server takes no larger text.
      if (given.size > 65536) throw new Problem("refuse", 413);
      const { account, name, signed, activity } = await change("/activity/check", { proof: await given.text() });
      const [title, rest] = changed(activity);
      const { status, operation } = activity.decision ?? {};
      // The passkey signed what the card shows. The site says the rest.
      const nodes = [
        file,
        note(t(SIGNED[status] ?? "This site confirms this for the account {name}:", { name })),
        operation ? card(operation, "card") : el("h2", {}, title),
        facts(...rest, [t("Account"), account], [t("Identity of the agent"), activity.agent],
          [t("Saved"), when(signed, EXACT)]),
      ];
      this.show = () => nodes;
      return t("This site signed this proof.");
    });
    return [file];
  }
}

// The forms of the values: a number in its decimal digits, any string, an IBAN, an HTTPS URL with its host, and the digest and
// the size of a content.
const DIGITS = /^(?:0|[1-9][0-9]*)$/;
const ANY = /(?:)/;
const IBAN = /^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/;
const HTTPS = /^https:\/\/([^/?#]+)([/?][^#]*)?$/;
const CONTENT = /^([0-9a-f]{64}):(0|[1-9][0-9]*)$/;

// The card of `operation`: its title with the identity `id`, and each field with its label and its value. It throws for
// a value that its kind cannot show, before any node of it reaches the page.
function card(operation, id) {
  const title = el("h2", { id }, exact(operation.title, ANY));
  const node = el("section", { className: "card" }, title, facts(...rows(operation)));
  node.setAttribute("aria-labelledby", id);
  return node;
}

// The optional fields with no value share one row. A blank text has its own, because it can delete what was there.
const absent = ({ value }) => value === null;
const rows = ({ fields }) => [
  ...fields.filter((field) => !absent(field)).map((field) =>
    [exact(field.label, ANY), value(field), field.kind === "amount" ? "amount" : ""]),
  [t("Not given"), fields.filter(absent).map(({ label }) => exact(label, ANY)).join(", ")],
];

// The nodes of the value of `field`: the one form of its kind.
function value(field) {
  switch (field.kind) {
    case "amount":
      return [`${decimal(exact(field.value, DIGITS), field.decimals)} ${/:(.+)/su.exec(exact(field.unit, /:./su))[1]}`];
    case "count":
      return [`${decimal(exact(field.value, DIGITS), 0)} ${exact(field.unit_label, ANY)}`];
    case "choice":
      return [exact(field.choices[exact(field.value, DIGITS)], ANY)];
    case "iban":
      return [exact(field.value, IBAN).match(/.{1,4}/g).join(" ")];
    case "https": {
      const [, host, rest] = HTTPS.exec(exact(field.value, HTTPS));
      return ["https://", el("strong", {}, host), rest];
    }
    case "resource":
      return [exact(field.value, ANY)];
    case "time":
      return [when(Number(exact(field.value, DIGITS)), EXACT)];
    case "text":
    case "lines":
      return [exact(field.value, ANY).trim() ? el("q", {}, field.value) : t("Blank")];
    case "content": {
      const [, digest, bytes] = CONTENT.exec(exact(field.value, CONTENT));
      return bytes === "0" ? [t("Blank")] : [
        el("strong", {}, ...t("{count} bytes that this page does not show", { count: decimal(bytes, 0) })),
        el("div", { className: "quiet" }, "SHA-256 ", el("code", {}, digest))];
    }
    default:
      throw new RangeError(`rsauthnz: no form of the kind ${field.kind}`);
  }
}

// The exact amount of `digits` steps with `decimals` places. Intl formats a decimal string with no rounding.
function decimal(digits, decimals, options) {
  if (!Number.isInteger(decimals)) throw new RangeError("rsauthnz: an amount with no decimals");
  const padded = digits.padStart(decimals + 1, "0");
  const point = padded.length - decimals;
  const text = decimals ? `${padded.slice(0, point)}.${padded.slice(point)}` : padded;
  const digitsOf = { minimumFractionDigits: decimals, maximumFractionDigits: decimals };
  return new Intl.NumberFormat(lang(), { ...digitsOf, ...options }).format(text);
}

// `value` when it is a string of `pattern`. Otherwise the card cannot show it.
function exact(value, pattern) {
  if (typeof value === "string" && pattern.test(value)) return value;
  throw new RangeError("rsauthnz: a value that its kind cannot show");
}

const elements = {
  "sign-in": SignIn, recovery: Recovery, invitation: Invitation, invite: Invite, account: Account, agents: Agents,
  pairing: Pairing, cli: Cli, agent: Agent, consent: Consent, approval: Approval, activity: Activity, proof: Proof,
};
for (const [name, element] of Object.entries(elements)) customElements.define(`rsauthnz-${name}`, element);
