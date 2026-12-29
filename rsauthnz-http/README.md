# rsauthnz-http

**Do not use in production.** Each minor version before 1.0 can change the API.

`rsauthnz-http` serves [rsauthnz](../README.md) routes with `http` requests and responses.
For [browser state changes](../docs/content/http-binding.md#the-state-change-check), it checks `Origin` and `Sec-Fetch-Site`.
It also manages cookies and redirects and verifies agent request signatures. Use your own framework and runtime.

[Quickstart](../docs/content/quickstart.md) · [HTTP routes](../docs/content/http-binding.md) · [Apache-2.0](../LICENSE)
