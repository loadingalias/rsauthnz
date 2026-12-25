// The page /cli of a CLI, or /agent of an agent: the person reviews the request of a user code, then approves or declines it.
import {
  agentApprove, agentDecline, agentRequest, cliApprove, cliDecline, cliRequest, Problem, signIn,
} from "/rsauthnz.js";

const element = (id) => document.getElementById(id);
const [form, code, details, message, verify] = ["review", "code", "details", "message", "verify"].map(element);
const buttons = [form.querySelector("button"), verify, element("approve"), element("decline")];
const cli = location.pathname === "/cli";
const [who, where] = cli ? ["CLI", "in your terminal"] : ["agent", "of your agent"];
const [request, approve, decline] = cli
  ? [cliRequest, cliApprove, cliDecline]
  : [agentRequest, agentApprove, agentDecline];
const routes = {
  loopback: `The ${who} runs on this computer. After the approval, your browser returns to it.`,
  workload: "The agent runs in the workload above.",
  code: cli
    ? "This CLI finishes without this browser. Approve it only if it runs on a computer that you control."
    : "The agent showed this code on another device.",
};
const problems = {
  verify: "Sign in with a passkey to review this request.",
  forget: "This passkey was removed. Sign in with another passkey.",
  check: "The response was lost. Review the request again, or look for it on your account page.",
  restart: `Check the code ${where}, and enter it again. After 5 wrong codes, or when the code expires, start again.`,
};
let reviewed;

async function review() {
  details.hidden = true;
  reviewed = undefined;
  const value = code.value.trim();
  const shown = await request(value);
  if (shown.approved) {
    message.textContent = `Already approved. Check your ${who}.`;
    return;
  }
  if (!cli) {
    // A verified workload comes first. The name is only what the agent says about itself.
    element("workload").hidden = !shown.workload;
    element("subject").textContent = shown.workload?.subject ?? "";
    element("issuer").textContent = shown.workload?.issuer ?? "";
    element("created").textContent = new Date(shown.created * 1000).toLocaleString();
    element("question").hidden = shown.route !== "code";
  }
  element("name").textContent = shown.name;
  element("route").textContent = routes[shown.route ?? (shown.loopback ? "loopback" : "code")];
  element("owner").textContent = shown.account;
  element("fingerprint").textContent = shown.fingerprint;
  reviewed = { code: value, accountId: shown.accountId };
  details.hidden = false;
  message.textContent = "";
}

async function run(action) {
  code.disabled = true;
  for (const button of buttons) button.disabled = true;
  verify.hidden = true;
  try {
    await action();
  } catch (error) {
    details.hidden = true;
    reviewed = undefined;
    const canceled = error.name === "NotAllowedError";
    const recovery = error instanceof Problem ? error.recovery : "";
    verify.hidden = !(canceled || recovery === "verify" || recovery === "forget");
    message.textContent = canceled
      ? "Sign-in was canceled. You can try again."
      : problems[recovery] ?? `This request is unavailable. Check the code ${where}.`;
  } finally {
    code.disabled = false;
    for (const button of buttons) button.disabled = false;
  }
}

code.oninput = () => {
  reviewed = undefined;
  details.hidden = verify.hidden = true;
  message.textContent = "";
};
form.onsubmit = (event) => {
  event.preventDefault();
  run(review);
};
verify.onclick = () => run(async () => {
  await signIn();
  try {
    await review();
  } catch (error) {
    if (error.recovery !== "verify" || location.protocol !== "http:") throw error;
    message.textContent = "Your passkey was accepted. Open this page over HTTPS so the browser can keep its session cookie.";
  }
});
element("approve").onclick = () => run(async () => {
  if (!reviewed) return;
  const { redirect } = await approve(reviewed.code, reviewed.accountId);
  details.hidden = form.hidden = true;
  if (redirect) {
    // The listener on this computer takes the one-use redirect code from the address.
    message.textContent = `Approved. Your browser returns to the ${who}.`;
    location.assign(redirect);
  } else {
    message.textContent = cli
      ? "Approved. Return to your terminal."
      : "Approved. The agent has no access until you grant it on your account page.";
  }
});
element("decline").onclick = () => run(async () => {
  if (!reviewed) return;
  await decline(reviewed.code);
  details.hidden = form.hidden = true;
  message.textContent = "Declined. The request ended.";
});

// The CLI or the agent opens this page with its code in the address.
const given = new URLSearchParams(location.search).get("code");
if (given) {
  code.value = given;
  run(review);
}
