// The approval page of an agent: the person reviews the request of the user code, then approves or declines it.
import { agentApprove, agentDecline, agentRequest, Problem, signIn } from "/rsauthnz.js";

const element = (id) => document.getElementById(id);
const form = element("review");
const code = element("code");
const details = element("details");
const message = element("message");
const verify = element("verify");
const buttons = [form.querySelector("button"), verify, element("approve"), element("decline")];
let reviewed;

const routes = {
  loopback: "The agent runs on this computer. After the approval, your browser returns to it.",
  workload: "The agent runs in the workload above.",
  code: "The agent showed this code on another device.",
};

async function review() {
  details.hidden = true;
  reviewed = undefined;
  const value = code.value.trim();
  const request = await agentRequest(value);
  if (request.approved) {
    message.textContent = "Already approved. Check your agent.";
    return;
  }
  // A verified workload comes first. The name is only what the agent says about itself.
  element("workload").hidden = !request.workload;
  element("subject").textContent = request.workload?.subject ?? "";
  element("issuer").textContent = request.workload?.issuer ?? "";
  element("name").textContent = request.name;
  element("created").textContent = new Date(request.created * 1000).toLocaleString();
  element("route").textContent = routes[request.route] ?? "";
  element("question").hidden = request.route !== "code";
  element("owner").textContent = request.account;
  element("fingerprint").textContent = request.fingerprint;
  reviewed = { code: value, accountId: request.accountId };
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
    if (error instanceof Problem && error.recovery === "verify") {
      verify.hidden = false;
      message.textContent = "Sign in with a passkey to review this request.";
    } else if (error instanceof Problem && error.recovery === "check") {
      message.textContent = "The response was lost. Check your agent, or the agents on your account page.";
    } else if (error instanceof Problem && error.recovery === "restart") {
      message.textContent = "Check the code of your agent, and enter it again. After 5 wrong codes, or when the code expires, start again in your agent.";
    } else if (error instanceof Problem && error.recovery === "forget") {
      verify.hidden = false;
      message.textContent = "This passkey was removed. Sign in with another passkey.";
    } else if (error.name === "NotAllowedError") {
      verify.hidden = false;
      message.textContent = "Sign-in was canceled. You can try again.";
    } else {
      message.textContent = "This request is unavailable. Check the code of your agent.";
    }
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
  await review();
});
element("approve").onclick = () => run(async () => {
  if (!reviewed) return;
  const answer = await agentApprove(reviewed.code, reviewed.accountId);
  details.hidden = form.hidden = true;
  if (answer.redirect) {
    // The agent listens on this computer. Its listener takes the one-use redirect code from the address.
    message.textContent = "Approved. Your browser returns to the agent.";
    location.assign(answer.redirect);
  } else {
    message.textContent = "Approved. The agent has no access until you grant it on your account page.";
  }
});
element("decline").onclick = () => run(async () => {
  if (!reviewed) return;
  await agentDecline(reviewed.code);
  details.hidden = form.hidden = true;
  message.textContent = "Declined. The request ended.";
});

// The agent opens this page with its code in the address.
const given = new URLSearchParams(location.search).get("code");
if (given) {
  code.value = given;
  run(review);
}
