// The page of the web example: each action calls the server through the browser adapter of rsauthnz-http.
import {
  signIn, signUp, signOut, renew, revoke, account as read, addPasskey, renamePasskey, removePasskey, renameAccount,
  invite, activate, recoveryCode, recover, agents, pairingCode, revokeAgent, signalAccepted, signalRenamed, Problem,
} from "/rsauthnz.js";

const $ = (id) => document.getElementById(id);
const show = (text) => { $("status").textContent = text; };

const routes = {
  loopback: "on its computer",
  workload: "from a verified workload",
  pairing: "with a pairing code",
  code: "with a code that it showed",
  client: "as an OAuth client",
};

const told = {
  verify: "Sign in with a passkey to confirm this change. Then the page makes the change.",
  forget: "This passkey was removed from the account. Sign in with another passkey.",
  restart: "The request did not finish. Try again.",
  check: "The response was lost. The page shows the current state: check it before you try again.",
  refuse: "The server refused this request.",
};

/** The change that waits for a new sign-in: the `verify` button signs in, then makes it. */
let waiting;

/**
 * The UTC day of `seconds` since the Unix epoch, in the language of the browser. The server keeps the day of the last
 * use of a passkey as the start of its UTC day, so a local date could come before the day of the registration.
 */
const day = (seconds) => new Date(seconds * 1000).toLocaleDateString(undefined, { timeZone: "UTC" });

/**
 * Runs `action`, and shows the recovery of a problem. `verify` keeps the action and shows the `verify` button: a new
 * sign-in replaces the session, and then the action runs again.
 */
async function run(action, formId) {
  show("");
  $("verify").hidden = true;
  waiting = undefined;
  try {
    await action();
    await load();
    if ((formId === "sign-in" || formId === "recover") && $("signed-in").hidden) {
      show(location.protocol === "http:"
        ? "Your passkey was accepted. Open this site over HTTPS so the browser can keep its session cookie."
        : "Your passkey was accepted, but the session is unavailable. Check that this site can use cookies.");
    }
  } catch (error) {
    if (error instanceof Problem && error.status === 503) show("The server is busy. Try again in a moment.");
    else if (error instanceof Problem && error.type?.endsWith("#name-taken")) show("Another account has this name. Choose another name.");
    else if (error instanceof Problem && error.recovery === "refuse" && formId === "sign-up") {
      show("Sign-up could not finish. If you already saved a passkey, select Sign in with a passkey.");
    } else if (error instanceof Problem && error.recovery === "refuse" && formId === "sign-in") {
      show("This passkey does not sign in to an account here. Sign in with another passkey, or recover the account.");
    } else if (error instanceof Problem) {
      show(told[error.recovery] ?? told.refuse);
      if (error.recovery === "verify") {
        waiting = action;
        $("verify").hidden = false;
      }
    }
    else if (error.name === "NotAllowedError" || error.name === "AbortError") show("The passkey request stopped. You can try again.");
    else if (error.name === "NotSupportedError") show("This browser or provider does not support the passkey request.");
    else throw error;
    await load();
  }
}

/**
 * Shows the account of the session, or the signed-out page. Each load also gives the passkey provider the names and
 * the passkeys of the account, so a provider learns a rename or a removal at the next sign-in on its device.
 */
async function load() {
  const account = await read();
  $("signed-in").hidden = !account;
  $("signed-out").hidden = !!account;
  if (!account) return;
  $("account").textContent = `${account.displayName} (${account.name})`;
  $("rename").elements.namedItem("name").value = account.name;
  $("rename").elements.namedItem("displayName").value = account.displayName;
  // A retired algorithm signs in no more. The recovery code depends on no algorithm, so it is the path back.
  $("retired").hidden = account.retired.length === 0;
  $("retired").textContent = `This site retired ${account.retired.join(", ")}. A passkey of a retired algorithm `
    + "no longer signs in. If each of your authenticators offers only retired algorithms, you can recover with your "
    + "recovery code, but you cannot add a passkey.";
  // A name of the owner first, then the provider of the AAGUID, then the browser and the day of the registration. A
  // passkey from before these fields has no times.
  const names = account.passkeys.map((passkey) => passkey.name || passkey.provider
    || (passkey.created === null ? "Passkey" : `${passkey.client}, ${day(passkey.created)}`));
  $("passkeys").replaceChildren(...account.passkeys.map((passkey, index) => {
    const item = document.createElement("li");
    const name = names[index];
    const facts = [passkey.synced ? "synced" : "on this device only"];
    // Two passkeys with one name differ by the time of their registration, in UTC as each day of the page.
    const tied = names.indexOf(name) !== names.lastIndexOf(name);
    if (passkey.created !== null) {
      facts.push(`added ${tied ? new Date(passkey.created * 1000).toLocaleString(undefined, { timeZone: "UTC", timeZoneName: "short" }) : day(passkey.created)}`);
    }
    if (passkey.used !== null) facts.push(`last used ${day(passkey.used)}`);
    const text = `${name} (${facts.join(", ")})`;
    item.textContent = text + (passkey.retired ? " (retired algorithm: no longer signs in)" : "");
    const rename = document.createElement("button");
    rename.textContent = "Rename";
    rename.onclick = () => {
      const name = prompt("New name of the passkey");
      if (name) run(() => renamePasskey(passkey.id, name));
    };
    const remove = document.createElement("button");
    remove.textContent = "Remove";
    remove.onclick = () => {
      if (confirm(`Remove the passkey ${text}? It no longer signs in. The sessions that it opened stay open: end them under Sessions.`)) {
        run(() => removePasskey(passkey.id));
      }
    };
    item.append(" ", rename, " ", remove);
    return item;
  }));
  $("sessions").replaceChildren(...account.sessions.map((session) => {
    const item = document.createElement("li");
    const time = (seconds) => new Date(seconds * 1000).toLocaleString(undefined, { timeZoneName: "short" });
    item.textContent = `${session.client}${session.current ? " (this browser)" : ""}, signed in `
      + `${time(session.started)}, last active ${time(session.used)} `;
    const end = document.createElement("button");
    end.textContent = "End";
    end.onclick = () => run(() => revoke(session.key));
    item.append(end);
    return item;
  }));
  // An agent with no grant has no access, such as a new agent. Mark it, so the person sees an agent that they did not add.
  $("agents").replaceChildren(...(await agents()).map((agent) => {
    const item = document.createElement("li");
    const added = new Date(agent.created * 1000).toLocaleString();
    item.textContent = `${agent.name}, added ${added} ${routes[agent.route] ?? ""}: `;
    const access = document.createElement("strong");
    access.textContent = agent.grant ? `access until ${new Date(agent.grant.deadline * 1000).toLocaleString()}` : "No access";
    const remove = document.createElement("button");
    remove.textContent = "Remove";
    remove.onclick = () => run(() => revokeAgent(agent.agent));
    item.append(access, " ", remove);
    return item;
  }));
  await signalRenamed(account);
  await signalAccepted({ ...account, credentialIds: account.passkeys.map((passkey) => passkey.id) });
}

const form = (id, action) => {
  $(id).onsubmit = (event) => {
    event.preventDefault();
    run(() => action(Object.fromEntries(new FormData(event.target))), id);
  };
};

form("sign-in", () => signIn());
form("sign-up", async ({ name }) => {
  await signUp(name);
  show("Your passkey is ready. Sign in with it.");
});
form("activate", async ({ invitation }) => {
  await activate(invitation);
  show("The account is active. Sign in with its passkey.");
});
form("recover", async ({ name, code }) => {
  await recover(name, code);
  show("Recovered. Make a new recovery code now: the old code is spent.");
});
form("invite", async ({ name }) => {
  show(`Send this invitation to ${name}: ${await invite(name)}`);
});
form("rename", ({ name, displayName }) => renameAccount(name, displayName));
$("add").onclick = () => run(() => addPasskey());
$("code").onclick = () => run(async () => show(`Your recovery code, shown once: ${await recoveryCode()}`));
$("pair").onclick = () => run(async () => {
  $("pairing-code").textContent = await pairingCode();
  $("pairing").hidden = false;
});
$("renew").onclick = () => run(async () => {
  await renew();
  show("Session renewed.");
});
$("sign-out").onclick = () => run(signOut);
$("verify").onclick = () => {
  const action = waiting;
  if (!action) return;
  run(async () => {
    await signIn();
    await action();
  });
};
load();
