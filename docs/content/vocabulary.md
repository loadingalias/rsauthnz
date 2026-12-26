# Name people, agents, actions, and resources

Each identifier has a kind, a namespace, and a value. The kind is a type, so an agent never passes for a person, and an action
never passes for a resource.

```rust
let read: Id<Action> = Id::new("acme.repo", "repo.read")?;
let resource: Id<Resource> = Id::new("acme.repo", "repo:x")?;
```

## Choose a name

- **Namespace:** a name of your application, in 1 to 64 lowercase letters, digits, `.`, `-`, and `_`. Never use `rsauthnz`, which
  holds the names of the library.
- **Value:** 1 to 2,048 visible ASCII characters with no space. Encode other text first, for example with percent-encoding.

Two identifiers are equal only when all bytes are equal, so use one form for each name. The text form is `namespace:value`, as in
`acme.repo:repo.read`. A page, a [CLI](cli.md), or a token holds this form.

Use a name that stays. Grants, budgets, and the audit log hold it, and a new name is a new resource.

rsauthnz names each person and each agent itself. `routes.session(&request)` and `routes.agent(…)` give the identifiers, so use them
as the keys of your own tables.

## CBOR forms

A program in another language writes an identifier as the CBOR array `[kind, namespace, value]`, with these numbers:

| Number | Kind | What it names |
| --- | --- | --- |
| 1 | `Human` | A person |
| 2 | `Workload` | A service or a host that acts for itself |
| 3 | `Agent` | An agent that acts for its human owner |
| 4 | `Authority` | A site, or another owner of accounts and policy |
| 5 | `Tenant` | A tenant that your application chooses |
| 6 | `Action` | An action on a resource, such as `repo.read` |
| 7 | `Resource` | A resource, such as a repository |
| 8 | `Audience` | The service that accepts a credential |
| 9 | `Purpose` | The purpose of a credential or a key |
| 10 | `Unit` | The unit of a budget, such as `iso4217:EUR` |
| 11 | `OperationType` | A [type of operation](operation-approval.md#declare-a-type-of-operation) that needs an approval |

A version is `[authority, coordinate]`, with the identifier of its owner and a byte string. A later version has a greater
coordinate, byte by byte, so write a counter with a fixed width. [`rsauthnz::id`](../../src/id/mod.rs) gives the types.
