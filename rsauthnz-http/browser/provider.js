// Call fetch once. Never put the callback parameters in a second URL.
const path = location.pathname;
history.replaceState(null, "", path);
const field = document.querySelector("meta[name=reply]");
const data = Uint8Array.fromBase64(field.content, { alphabet: "base64url" });
field.remove();
// The page that started the request, or the page that it gave (`rsauthnz.js`). Never a page of another site.
const given = URL.parse(sessionStorage.getItem("rsauthnz.next") ?? "/", location.origin);
const next = given?.origin === location.origin ? given.href : "/";
const response = await fetch(path, {
  method: "POST", redirect: "error",
  headers: { "Content-Type": "application/octet-stream" }, body: data,
}).catch(() => null);
if (response?.ok) {
  location.replace(next);
} else {
  const { type } = await response?.json().catch(() => {}) ?? {};
  const [said, textContent] = type?.endsWith("#no-account")
    ? ["No account here has this sign-in. ", "Return to the site to make an account."]
    : ["The site could not confirm the result. ", "Return to the site to check your account."];
  document.body.replaceChildren(said, Object.assign(document.createElement("a"), { href: next, textContent }));
}
