# Store the policy as data

With `rsauthnz-policy`, "Bob can view this document" is a record of your store. A share button changes it with one call, and no
build. Use it when people decide who can do what. If a build can hold each rule, a [compiled policy](authorization.md) is simpler.

## The model

| Record | Meaning | Example |
| --- | --- | --- |
| Tuple | One principal has one relation to one resource, with or without an end | `alice` is `owner` of `example:doc-1` |
| Link | One resource has one relation to at most 4 other resources | `example:doc-1` has the `parent` `example:folder-7` |
| Rule | An action holds for a path: links from the resource, and then one tuple | `example:doc.read` holds for `parent`, then `viewer` |

A principal holds an action when one rule of the action holds. If more than one holds, the rule whose tuple ends last decides,
and then the first one. A rule with an empty path gives its action to each person, on each resource. A tuple names a person or a
workload. An agent has access only through the [grant](grants.md) of its owner.
[`rsauthnz_policy`](../../rsauthnz-policy/src/lib.rs) gives each bound, such as 64 rules and 4 relations in a path.

## Set up the policy

Write the rules in your code, and commit them at each start of the server:

```rust
let auth = Auth::builder("https://app.example", "Example")
    .stored(Stored::load)
    .build(store, &custody, clock)
    .await?;

let (owner, viewer) = (Relation::new("owner")?, Relation::new("viewer")?);
let rule = |action, path| Rule { action, path, requires: Requirements::PASSKEY, secret: false };
let rules = Rules::new(vec![
    rule(Id::new("example", "doc.read")?, vec![viewer.clone()]),
    rule(Id::new("example", "doc.read")?, vec![owner.clone()]),
    // An owner of a document changes its viewers.
    rule(viewer.guard().clone(), vec![owner.clone()]),
])?;
let host = Principal::Workload(Id::new("example", "server")?);
change(&auth, By::Host(&host), Change::Rules(&rules)).await?;
```

A change that the store already holds commits nothing, so a repeat is safe. Before the first rules, each operation that needs the
policy refuses with `auth::Error::NoPolicy`.

Then use the `Auth` as with a compiled policy: [check a person](authorization.md#check-a-person) and
[check an agent](authorization.md#check-an-agent) do not change.

## Change a relation

When a person makes a document, your server writes its first tuple:

```rust
let tuple = Tuple { resource: &document, relation: &owner, principal: &alice };
change(&auth, By::Host(&host), Change::Tuple(tuple, None)).await?;
```

`By::Host` checks nothing. Use it only for work that your own code authorizes. For the request of a person, check the guard of the
relation, and give the scope:

```rust
let scope = auth.check(access.session().evidence(), viewer.guard(), &document).await?;
let tuple = Tuple { resource: &document, relation: &viewer, principal: &bob };
change(&auth, By::Scope(&scope), Change::Tuple(tuple, None)).await?;
```

The guard of `viewer` is the action `rsauthnz.relation:viewer`. A rule must give it, as the third rule of the setup does. If the
person loses the relation between the check and the commit, the change refuses with the recovery `restart`.

- `Change::Tuple(tuple, Some(end))` gives a relation that ends, such as access for one day.
- `Change::Remove(tuple)` takes the relation back. The next check refuses, and so does the next request of each agent of that
  person. An effect with an [open hold](budgets.md#wait-for-open-holds-after-a-revocation) can still commit.
- `Change::Link { from, relation, to }` writes a link, such as the `parent` of a document or a group. An empty `to` removes it.

To commit a change together with your own records, make a [proposal](transitions.md) with `rsauthnz_policy::propose`.

## Change the rules

Commit the new rules as in the setup. An operator who changes them from a page needs the action `rules_action()` on
`rsauthnz:site`.

New rules are a new version of the policy. Each scope of the earlier version ends, and each grant of an agent stops until its
owner gives it again. Each server loads the new rules by itself. A changed tuple or link has none of these effects. The first
rules of a site that had a compiled policy have the same effect.

## Restore and move

A [restore](restore.md) keeps the current rules, and brings back no tuple and no link that you removed. It loses each one that you
wrote after the snapshot, so write them again. A [move](export.md) takes the complete policy with it.

## Bring a model from OpenFGA or SpiceDB

These systems define a relation from other relations. Here, write one rule for each path that gives the action:

| Their model | Rules here |
| --- | --- |
| `viewer` includes `editor` | One rule of the action for `viewer`, and one for `editor` |
| `viewer` from `parent` | One rule of the action for `parent`, then `viewer` |
| A group as a subject | A link from the resource to the group, and one rule for that link, then `member` |

An intersection, an exclusion, a condition on an attribute, and one resource that is public have no form here. Use a compiled
`Policy` for them.

## When a check refuses

- `Undecided::Bound`: the decision needs more than 4 reads of 4 records. Use fewer rules or shorter paths for the action.
- `Undecided::Store`: `authz::check` and the [workload issuer](workload.md) read no store. Give them a compiled policy.

## Tested with

`go-authzen` v0.1.1, an independent AuthZEN client, got the same answers as the check in the process for 18 cases, at the
[evaluation endpoints](authorization.md#decide-for-another-service).
