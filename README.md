# rsauthnz

**DO NOT USE IN PRODUCTION.**

rsauthnz is authentication and authorization for Rust services: for people, and for the agents
that they own. People sign in with passkeys. A person grants an agent named actions on named
resources until a set time, and can revoke the grant at once. All cryptography comes from rscrypto,
with post-quantum signatures by default. It needs no specific web framework, runtime, or database.

rsauthnz is in development. Each release can change the API.

Start with [Quickstart: passkeys and sessions](docs/content/quickstart.md).

rsauthnz is one part of a family of Rust libraries:
[rscrypto](https://github.com/loadingalias/rscrypto) (cryptography),
[rsasync](https://github.com/loadingalias/rsasync) (runtime),
[rsnetwork](https://github.com/loadingalias/rsnetwork) (networking),
rsauthnz (auth), and
[rscodec](https://github.com/loadingalias/rscodec) (codecs).

## License

We license the code in this repository under [Apache-2.0](LICENSE).
This includes the core library and the PostgreSQL binding.
You can use the library in a commercial service.

We license our multi-tenant server and management console separately.
This repository contains neither product.
