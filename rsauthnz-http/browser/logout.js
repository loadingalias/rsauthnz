// Only the state makes the round trip in the URL. A return cannot change a session.
const key = "rsauthnz.logout";
if (location.pathname === "/provider/logged-out") {
  const states = new URLSearchParams(location.search).getAll("state");
  history.replaceState(null, "", location.pathname);
  if (states.length === 1 && states[0] && states[0] === sessionStorage.getItem(key)) {
    sessionStorage.removeItem(key);
    location.replace("/");
  } else {
    document.body.textContent = "Cannot confirm the provider sign-out.";
  }
}
