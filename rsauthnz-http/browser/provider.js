// Call fetch once. Never put the callback parameters in a second URL.
const path = location.pathname;
history.replaceState(null, "", path);
const field = document.querySelector("meta[name=reply]");
const data = Uint8Array.fromBase64(field.content, { alphabet: "base64url" });
field.remove();
const response = await fetch(path, {
  method: "POST", credentials: "same-origin", redirect: "error",
  headers: { "Content-Type": "application/octet-stream" }, body: data,
}).catch(() => null);
if (response?.ok) {
  location.replace("/");
} else {
  const home = document.createElement("a");
  home.href = "/";
  home.textContent = "Return to the site to check your account.";
  document.body.replaceChildren("The site could not confirm the result. ", home);
}
