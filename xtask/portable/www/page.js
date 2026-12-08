// The page script of `cargo xtask portable`. It starts one dedicated Worker, which runs the core, and shows the approval
// component of each review of `reviews/` under the Content Security Policy of the page. It posts one report to the
// server of the command: the user agent, the report of the Worker, and the lines of the page cases.
import { asserted } from "/rsauthnz.js";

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
    const element = document.querySelector(`rsauthnz-approval[instance="${instance}"]`);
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
  lines.push(`approval status: ${root.querySelector("p").textContent}`);
  lines.push(`approval buttons: ${[...root.querySelectorAll("button")].map((button) => button.textContent).join(", ")}`);
  return lines;
}

// A refused value must leave the card and the button absent.
function refusal({ element, shown }) {
  const instance = element.getAttribute("instance");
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

let evaluated = false;
try {
  evaluated = eval("true");
} catch {}
const csp = globalThis.inline || evaluated ? "FAIL" : "ok";
// Listen to every element before the component starts its reviews. The replies can arrive in any order.
const reviews = Promise.all(["kinds", "number", "choice", "time", "kind"].map(outcome));
await import("/rsauthnz-approval.js");
const [accepted, ...refused] = await reviews;
const lines = [...card(accepted), ...refused.map(refusal), await assertionRecovery(), `csp: ${csp} an inline script and eval do not run`];
const report = `${navigator.userAgent}\n${await worker}${lines.join("\n")}\n`;
fetch(`/report${location.search}`, { method: "POST", body: report });
