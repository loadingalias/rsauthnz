# Put approvals before an MCP server

[`rsauthnz-site`](site.md) stands between an agent and your MCP server. A person gives the agent some of the tools, with a budget
and an end. A call that needs an approval waits for the passkey of this person. Then it reaches your server one time, with the
arguments that the person read.

Your server needs no new code. The server and the client need revision 2026-07-28 of MCP over HTTP. The current SDKs for
TypeScript, Python, Go, C#, Java, and Rust have it.

## See an approval

This needs no server of your own.

1. [Start `rsauthnz-site dev`](site.md#try-it-on-your-computer), and make an account at `http://localhost:8080`.
2. Add the site to your client. For Claude Code:

   ```sh
   claude mcp add --transport http shop http://localhost:8080/mcp
   ```

3. Enter `/mcp` in Claude Code, and sign in to `shop`. The page shows the access that the client asks for. Give it.
4. Ask the agent to order shoes for 30 EUR. The client opens a page with the order. Approve it with your passkey, or deny it
   with a reason for the agent.

An order of at most 20 EUR runs at once. The first page of the site shows what the agent can still do alone. There you can also
end its access.

## Put the site before your server

1. Make a secret, and let your server refuse each request without `Authorization: Bearer <secret>`. Then no agent can go
   around the site. The file has the name that the site gives to your server, here `shop`:

   ```sh
   mkdir -p .rsauthnz/credentials
   openssl rand -hex 32 > .rsauthnz/credentials/shop
   ```

2. Make the file of the site from the tools of your server:

   ```sh
   rsauthnz-site tools shop http://localhost:9000/mcp > site.jsonc
   ```

3. Read the file. It has the text of each tool, which goes to the model of each agent. A tool with the hint `readOnlyHint` has
   the action `shop:read`, and needs no approval. Each call of another tool needs one. Correct the `action` where that is wrong.
4. Start the site, and connect your client as above:

   ```sh
   rsauthnz-site dev site.jsonc
   ```

For a second server, run `tools` with another name, and copy its lines into the same file. If two servers have a tool with the
same name, give one of them another `name`, and add its name at the server as `"tool"`.

## Show an amount, and give it a budget

The card shows each argument in full, as a text of the agent. With its own kind, a price becomes an amount with a currency,
which can have a budget. Here, a person gives at most 100 EUR in 7 days, and approves each order of more than 20 EUR:

```jsonc
{
  "origin": "https://auth.example.com",
  "name": "Example",
  "servers": { "shop": "https://shop.example.com/mcp" },
  "rules": [{ "action": "shop:order.place" }],
  "permissions": [{
    "action": "shop:order.place",
    "resource": "shop:all",
    "budget": { "unit": "iso4217:EUR", "limit": 10000, "period": "7d", "threshold": 2000 },
  }],
  "words": { "shop:all": "", "shop:order.place": "Order for you" },
  "operations": [{
    "type": "shop:place_order",
    "title": "Place an order",
    "fields": [
      { "name": "article", "label": "Article", "kind": "text", "max": 64 },
      { "name": "price", "label": "Price", "kind": "amount", "unit": "iso4217:EUR", "decimals": 2 },
      { "name": "note", "label": "Note", "kind": "lines", "max": 1000, "optional": true },
    ],
    "cost": "price",
  }],
  "tools": [{
    "name": "place_order",
    "server": "shop",
    "action": "shop:order.place",
    "resource": "shop:all",
    "operation": "shop:place_order",
    // The server gets 20.50 and not 2050.
    "fields": { "price": "decimal" },
    "digest": "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU",
  }],
}
```

| Argument | `kind` of its field | Form in `fields` of the tool |
| --- | --- | --- |
| `20.5` or `"20.50"` | `amount` | `"decimal"` |
| `2050`, in the smallest unit | `amount` | `"minor"` |
| A whole number | `count`, or `time` for seconds since 1970 | None |
| A text | `text` for one line, `lines`, `choice`, `iban`, `https`, or `resource` | None |
| A file, or a text that is too long for a card | `content` | None |
| Another value, such as a list | `lines` | `"json"` |
| All arguments that no other field has | `lines`, with `"optional": true` | `"rest"` |
| No argument, and the same cost for each call | `count` or `amount` | The number |

- With `"optional": true`, a call can leave out the argument of a field. The card then shows it as not given.
- For a `content`, the card shows the size and the SHA-256 digest. The person approves exactly these bytes, but does not read them.
- With the number, each call of a tool can cost one record. So a budget limits how many records an agent reads.

## Serve it

In the [host file](site.md#serve-the-site), `credentials` names the directory with these secrets. The site reads the secret for
each call, so a new one needs no restart. Only a server on the same computer can have an address with `http://`.

## When a tool does not work

The command `tools` and the log of the site give the cause:

| Message | Correction |
| --- | --- |
| `Unsupported protocol version`, or `Mcp-Session-Id header is required` | Your server has an earlier revision. Update its SDK |
| `its credential is absent or wrong` | Write the secret of your server to the file with its name |
| `its digest is now …` | Your server changed the text or the arguments of the tool, so no agent can use it. Run `tools` again, read the new text, and copy the digest |

After a lost answer of your server, the agent learns that the call can have run. The site never sends it again.

## Limits

- A call waits 5 minutes for its person. With a longer [`wait`](site.md#write-the-file-of-your-site) in the operation, the person
  can decide later. The model then gets the address of the page, and calls the tool again in the 5 minutes after the approval.
- A client that cannot open a page gets its address for the person.
- A card shows at most 8 KiB, with at most 4 KiB for each argument. A call with more refuses.
- A call has at most 64 KiB. An answer has at most 1 MiB, and arrives in 50 seconds.
- Only tools pass, with no resource, prompt, or question of your server.

## Tested

The official TypeScript SDK 2.6.0 ran on 2027-01-02, as the client and as the server. The client had the public document of
Claude Code.
