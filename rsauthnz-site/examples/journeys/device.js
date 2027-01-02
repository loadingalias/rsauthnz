// Runs first in each page of the site. It takes the place of the passkey provider, and gives `parent.device`, which
// outlives the page, what the page does outside of its own document.
{
  const { device } = parent;
  // The page before this one can still run for a moment, and its autofill is not for the next step.
  const here = device.page = {};
  device.select = undefined;
  const base64url = (bytes) => new Uint8Array(bytes).toBase64({ alphabet: "base64url", omitPadding: true });
  const credential = async (step, { challenge }) => {
    const json = JSON.parse(await device.run(step, JSON.stringify({ challenge: base64url(challenge) })));
    return { id: json.id, toJSON: () => json };
  };
  // Safari can drop a property of `navigator.credentials`, but not one of its prototype.
  CredentialsContainer.prototype.create = async ({ publicKey }) => {
    const made = await credential(`create?${base64url(publicKey.user.id)}`, publicKey);
    device.passkey = device.passkeys++;
    return made;
  };
  CredentialsContainer.prototype.get = async ({ identity, publicKey, mediation, signal }) => {
    // The person selects a passkey of the autofill, or does something else.
    if (mediation) {
      await new Promise((resolve, reject) => {
        if (device.page === here) device.select = resolve;
        signal.addEventListener("abort", () => reject(signal.reason));
      });
    }
    if (typeof device.passkey === "string") throw new DOMException("The prompt gave nothing.", device.passkey);
    return identity ? { token: "signed" } : credential(`get?${device.passkey}`, publicKey);
  };
  PublicKeyCredential.getClientCapabilities = async () => ({ conditionalGet: true });
  for (const signal of ["UnknownCredential", "AllAcceptedCredentials", "CurrentUserDetails"]) {
    PublicKeyCredential[`signal${signal}`] = async (details) => device.signals.push([signal, details]);
  }

  // `device.answers` has an answer in place of the answer of the site, by its path.
  const { fetch } = globalThis;
  globalThis.fetch = async (path, init) => device.answers[path]?.() ?? fetch(path, init);
  // The file of a download, which reaches no disk.
  URL.createObjectURL = (file) => {
    device.file = file;
    return "#";
  };

  for (const name of ["signedin", "signedout", "reviewed", "approved", "denied", "failed"]) {
    addEventListener(name, ({ target }) => device.events.add(`${target.localName} ${name}`));
  }
  addEventListener("error", ({ message }) => device.errors.push(message));
  addEventListener("unhandledrejection", ({ reason }) => device.errors.push(`${reason}`));
  document.addEventListener("securitypolicyviolation", ({ violatedDirective, blockedURI }) => {
    // Safari reports an inline style for each <select>, also in a page with no script.
    if (violatedDirective === "style-src-attr" && navigator.vendor.startsWith("Apple")) return;
    device.errors.push(`${violatedDirective} blocks ${blockedURI}`);
  });
  globalThis.configure = async (settings) => (await import("/rsauthnz-components.js")).configure(settings);
}
