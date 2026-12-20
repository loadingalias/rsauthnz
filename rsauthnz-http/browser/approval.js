// The approval component of rsauthnz: the element `<rsauthnz-approval>`, the cards of a set of pending operations of
// one agent and their approval with one passkey assertion, with no dependency. Each kind of field has one renderer,
// which gives text, never markup. A card with a value that its kind cannot render shows nothing, so the element
// approves nothing that it did not show.
import { approvalApprove, approvalDeny, approvalReview } from "./rsauthnz.js";

// A constructed style sheet, which a Content Security Policy with no inline style admits. Color and font come from
// the page.
const STYLE = new CSSStyleSheet();
STYLE.replaceSync(`:host { display: block }
dd { margin: 0 0 0.75em; overflow-wrap: anywhere }
q { display: block; border-inline-start: 0.25em solid; padding-inline-start: 0.5em }
button { font: inherit; padding: 0.5em 1em }`);

// A time with its seconds and the name of its zone, so that the card shows the exact value.
const TIME = {
  year: "numeric",
  month: "long",
  day: "numeric",
  hour: "numeric",
  minute: "2-digit",
  second: "2-digit",
  timeZoneName: "short",
};

// The forms of the values: a number in its decimal digits, any string, an IBAN, and an HTTPS URL with its host.
const DIGITS = /^(?:0|[1-9][0-9]*)$/;
const ANY = /(?:)/;
const IBAN = /^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/;
const HTTPS = /^https:\/\/([^/?#]+)([/?][^#]*)?$/;

// The status after a failure, by the recovery of its `Problem`.
const FAILED = {
  restart: "This request ended.",
  check: "The outcome is not known. Load this page again.",
  verify: "Sign in again, then load this page again.",
};

/** `<rsauthnz-approval>`: the cards of the pending approvals of the query `query` (attribute; default the query of
 * the page, `?instance=` once for each), a button that approves them with one passkey assertion and user verification,
 * and a button that denies them. Each card shows the title of the type, and each field with its label and its value,
 * formatted for the `lang` of the page. A time shows in the zone of the device, or in the IANA zone of the attribute
 * `time-zone`, such as the zone of the account. Events: `reviewed` after the cards show (`detail`: the answer of
 * `approvalReview`), `approved` and `denied` after the commit, and `failed` (`detail`: the error). */
export class Approval extends HTMLElement {
  #started = false;

  connectedCallback() {
    if (this.#started) return;
    this.#started = true;
    const root = this.attachShadow({ mode: "open" });
    root.adoptedStyleSheets = [STYLE];
    const status = element("p");
    status.setAttribute("role", "status");
    root.append(status);
    const lang = this.closest("[lang]")?.lang || undefined;
    const failed = (error) => {
      status.textContent = FAILED[error.recovery] ?? "This request cannot be approved.";
      this.dispatchEvent(new CustomEvent("failed", { bubbles: true, detail: error }));
    };
    approvalReview(this.getAttribute("query") ?? undefined).then((review) => {
      // Each card is complete before it reaches the page, and the button approves only this review.
      const time = new Intl.DateTimeFormat(lang, { ...TIME, timeZone: this.getAttribute("time-zone") ?? undefined });
      const shown = review.operations.map((item, at) => card(item.operation, lang, time, `title-${at}`));
      const ends = time.format(new Date(review.expires * 1000));
      const approve = element("button", "Approve with a passkey");
      const deny = element("button", "Deny");
      const buttons = [approve, deny];
      const settle = (state) => buttons.forEach((button) => (button.disabled = state));
      const done = (text, event) => {
        buttons.forEach((button) => button.remove());
        status.textContent = text;
        this.dispatchEvent(new CustomEvent(event, { bubbles: true }));
      };
      for (const button of buttons) button.type = "button";
      approve.onclick = () => {
        settle(true);
        approvalApprove(review).then(
          // An instance that ended before the approval gets none.
          ({ instances }) => {
            const [count, all] = [instances.length, review.operations.length];
            done(count === all ? "Approved." : `Approved ${count} of ${all}. The others ended.`, "approved");
          },
          (error) => {
            // The passkey step sent nothing, so the person can try again. After a request, the outcome is the server's.
            if (error instanceof DOMException) settle(false);
            else buttons.forEach((button) => button.remove());
            failed(error);
          },
        );
      };
      deny.onclick = () => {
        settle(true);
        approvalDeny(review).then(
          () => done("Denied.", "denied"),
          (error) => {
            buttons.forEach((button) => button.remove());
            failed(error);
          },
        );
      };
      status.textContent = `This request ends at ${ends}.`;
      root.prepend(...shown);
      root.append(...buttons);
      this.dispatchEvent(new CustomEvent("reviewed", { bubbles: true, detail: review }));
    }).catch(failed);
  }
}

// The card of `operation`: its title with the identity `id`, and each field with its label and its value. It throws for
// a value that its kind cannot render, before any node of it reaches the page.
function card(operation, lang, time, id) {
  const title = element("h2", form(operation.title, ANY));
  title.id = id;
  const list = element("dl");
  for (const field of operation.fields) {
    list.append(element("div", element("dt", form(field.label, ANY)), element("dd", ...value(field, lang, time))));
  }
  const section = element("section", title, list);
  section.setAttribute("aria-labelledby", id);
  return section;
}

// The nodes of the value of `field`: the one renderer of its kind. `time` formats a time.
function value(field, lang, time) {
  switch (field.kind) {
    case "amount":
      return [`${decimal(lang, form(field.value, DIGITS), field.decimals)} ${code(field.unit)}`];
    case "count":
      return [`${decimal(lang, form(field.value, DIGITS), 0)} ${form(field.unit_label, ANY)}`];
    case "choice":
      return [form(field.choices[form(field.value, DIGITS)], ANY)];
    case "iban":
      return [form(field.value, IBAN).match(/.{1,4}/g).join(" ")];
    case "https": {
      const [, host, rest = ""] = HTTPS.exec(form(field.value, HTTPS));
      return ["https://", element("strong", host), rest];
    }
    case "resource":
      return [form(field.value, ANY)];
    case "time":
      return [time.format(new Date(Number(form(field.value, DIGITS)) * 1000))];
    case "text":
      return [element("q", form(field.value, ANY)), " ", element("small", "from the request")];
    default:
      throw new RangeError(`rsauthnz: no renderer of the kind ${field.kind}`);
  }
}

// The exact amount of `digits` steps with `decimals` places. Intl formats a decimal string with no rounding.
function decimal(lang, digits, decimals) {
  if (!Number.isInteger(decimals)) throw new RangeError("rsauthnz: an amount with no decimals");
  const padded = digits.padStart(decimals + 1, "0");
  const point = padded.length - decimals;
  const exact = decimals ? `${padded.slice(0, point)}.${padded.slice(point)}` : padded;
  const format = { minimumFractionDigits: decimals, maximumFractionDigits: decimals };
  return new Intl.NumberFormat(lang, format).format(exact);
}

// The code of the unit `namespace:value`: its value, such as `EUR` of `iso4217:EUR`.
const code = (unit) => form(unit, /:./su).slice(unit.indexOf(":") + 1);

// `value` when it is a string of `pattern`. Otherwise the card cannot render it.
function form(value, pattern) {
  if (typeof value === "string" && pattern.test(value)) return value;
  throw new RangeError("rsauthnz: a value that its kind cannot render");
}

// An element `tag` with the text or the nodes of `children`. A string becomes a text node, never markup.
function element(tag, ...children) {
  const node = document.createElement(tag);
  node.append(...children);
  return node;
}

customElements.define("rsauthnz-approval", Approval);
