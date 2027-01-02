# Show a journey with a component

The route set serves a module at `/rsauthnz-components.js`. It has one HTML element for each journey of a person, from the sign-in
to the approval of an agent. An element shows the state of the server, runs each step, and tells the person each result. The module
needs no build step and no other package, and it is about 22 KB with gzip. Version 0.1.0 does not have it.

```html
<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>Account</title>
<h1>Account</h1>
<rsauthnz-sign-in></rsauthnz-sign-in>
<rsauthnz-account></rsauthnz-account>
<script type="module" src="/rsauthnz-components.js"></script>
```

A person makes an account on this page, and then manages it there. [`rsauthnz-site`](site.md) has a page for each journey.

## Select the elements

| Element | The person | Page |
| --- | --- | --- |
| `<rsauthnz-sign-in>` | Signs in, makes an account, or recovers one | Any |
| `<rsauthnz-account>` | Manages [the account](accounts.md): names, passkeys, sessions, recovery code, CLIs, provider links, export, erasure | Any |
| `<rsauthnz-recovery>` | Opens the account with a [recovery code](recovery.md) | Any |
| `<rsauthnz-invite>` | Makes the link of an [invitation](accounts.md#issue-an-invitation) | Any |
| `<rsauthnz-invitation>` | Makes the account of an invitation | `/join` |
| `<rsauthnz-agents>` | Sees [what each agent can do alone](budgets.md#show-what-an-agent-can-do-alone), and changes or ends its access | Any |
| `<rsauthnz-activity>` | Sees [each change](accounts.md#show-the-activity-of-an-account) of the access of the account, and saves a proof of it | Any |
| `<rsauthnz-proof>` | Checks a [proof](proofs.md). It needs no account | `/proof` |
| `<rsauthnz-pairing>` | Makes the code that [pairs an agent](agent-enrollment.md#pair-an-agent) | Any |
| `<rsauthnz-agent>` | Reviews a [new agent](agent-enrollment.md), and gives its first access | `/agent` |
| `<rsauthnz-cli>` | Reviews a [new CLI](cli.md#prepare-the-site) | The page that your CLI opens, such as `/cli` |
| `<rsauthnz-consent>` | Gives access to an [OAuth client](bearer-bridge.md#show-the-consent-page) | `/oauth/authorize` |
| `<rsauthnz-approval>` | [Approves an operation](operation-approval.md#show-the-approval-page) or a grant request, or denies it with a reason for the agent. Lists what waits | `/approve` |

- A signed-out person gets one sign-in, and then the journey of the page. So a review page needs no `<rsauthnz-sign-in>`.
- A change that needs a [recent sign-in](accounts.md#fresh-user-verification) asks for the passkey, and then runs. A person with
  no passkey signs in at the provider again, or [adds a passkey](accounts.md#add-the-first-passkey), and then makes the change again.
- After a lost answer, an element loads the current state. It never sends the change again.
- `next="/home"` on `<rsauthnz-sign-in>` or `<rsauthnz-invitation>` names the page after the sign-in. A `?next=` in the address
  replaces it. A page of another site does not open.
- `page="/welcome"` on `<rsauthnz-invite>` names the page of the invitation. The default is `/join`.
- `page="/approve"` on `<rsauthnz-approval>` makes a list for another page, such as the first page of your site. The list opens
  each review at this path, and shows nothing when nothing waits.
- `page="/check"` on `<rsauthnz-activity>` names the page with `<rsauthnz-proof>`. The default is `/proof`.
- `query="?code=…"` on an element that reviews a request replaces the query of the page. When you change it, the element shows
  the other request.

An element uses only the public calls of the [browser adapter](browser-adapter.md). So you can replace each one with your own.

## Set the access and the words

Load this script on each page, such as `/site.js`, in place of the module:

```js
import { configure } from "/rsauthnz-components.js";

configure({
  permissions: [
    { resource: "app:notes", action: "app:notes.read" },
    {
      resource: "app:shop",
      action: "app:order.place",
      budget: { unit: "iso4217:EUR", limit: 5000, period: 7 * 24 * 60 * 60, threshold: 2000 },
    },
  ],
  words: { "app:notes": "", "app:notes.read": "Read your notes", "app:shop": "", "app:order.place": "Order for you" },
});
```

| Member | Value | Default |
| --- | --- | --- |
| `permissions` | The access that a person can give to an agent, with an optional [budget](budgets.md#set-a-budget). `approval: true` says that your policy demands an approval of each operation, so the element offers no less | None |
| `words` | Your text for an identifier, or for an English text of an element. An empty text leaves an identifier out | The identifier, and the English text |
| `providers` | The name of each [identity provider](provider-sign-in.md) by its issuer: `{ "https://accounts.google.com": "Google" }` | None |
| `signUp` | `false` when only an invitation makes an account | `true` |
| `timeZone` | The IANA time zone of each time | The zone of the device |

`permissions` is only an offer: your [policy](authorization.md) decides on each grant. The person can change the limit and the
threshold of a budget, and the end of the access, which is after 30 days by default. When an agent asks for an action with no
budget, the element shows the budget of your offer.

For another language, set `lang` of the page, which also selects the form of each number and each time. Then give your text for
each English text of [`components.js`](../../rsauthnz-http/browser/components.js), and keep each `{…}`:
`{ "Signed in as {name}.": "Angemeldet als {name}." }`.

## Set the look

An element takes the font, the color, and the `color-scheme` of your page. Five properties set the other parts. For a page with a
light and a dark scheme, give two colors:

```css
:root {
  color-scheme: light dark;
  --rsauthnz-accent: light-dark(#6d28d9, #c4b5fd); /* The main button, the links, and the focus */
  --rsauthnz-accent-text: light-dark(#fff, #2e1065); /* The text of the main button */
  --rsauthnz-danger: light-dark(#b91c1c, #fca5a5); /* A button that ends something */
  --rsauthnz-line: light-dark(#737373, #a3a3a3); /* The borders */
  --rsauthnz-radius: 0; /* The corners */
}
```

Give the accent a contrast of 4.5 on a card too. A card is your page with 5% of its text color.

An element has the state `signed-in` or `signed-out`, which your style sheet can use:

```css
body:has(:state(signed-out)) nav { display: none }
```

## Listen to an element

Each event bubbles from its element:

| Event | When | `detail` |
| --- | --- | --- |
| `signedin`, `signedout` | A session started or ended in this page | The account, or nothing |
| `reviewed` | A review shows its request | The request |
| `approved`, `denied` | The decision committed | Nothing |
| `failed` | An action failed. The element shows the cause to the person | The [`Problem`](browser-adapter.md#handle-a-problem), or the error of the browser |

## Keep the page safe

- Send the page with `Content-Security-Policy: default-src 'self'`. An element needs no inline script and no inline style. Safari
  reports one violation of `style-src-attr` for each `<select>` of any site, and blocks nothing.
- Add no foreign script. Each script of the page can use the session of the person.
- An element puts each name, and each text of an agent, into the page as text and never as markup.
- When the approval cannot show a value exactly, it shows no card and no button.

## Tested browsers

Each journey passes in Chrome 159, Firefox 162.0.2, and Safari 27.2 on macOS 27.2.1, under this policy and with a test
authenticator. axe-core 4.14.1 finds no violation of WCAG 2.2 AA, in light and in dark colors. No check with a screen reader ran.
