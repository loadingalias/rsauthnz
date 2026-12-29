# Security Policy

Email [security@rebasedinc.com](mailto:security@rebasedinc.com) or use the [private GitHub form](https://github.com/loadingalias/rsauthnz/security/advisories/new).
Do not open a public issue.

Include:

- the affected release or commit;
- a minimal reproducer or proof of concept;
- the expected behavior, the actual behavior, and the security impact;
- the relevant features, storage binding, custody, and operating system.

Automated and AI-assisted reports must include the inputs, outputs, traces,
or reproduction steps that show the finding.
Never send live keys, credentials, personal data, or other secrets.
Use synthetic values.

## Supported releases

Security fixes go into the latest published release.
Reproduce the issue there if you can.
Reports about older releases are welcome when the issue can still affect current code.

## Scope

Report issues in a crate of this repository that can affect users or published artifacts,
including:

- a passkey, session, credential, grant, or approval that serves when it must refuse;
- access that continues after its end or its revocation, also after a restore or a move;
- an operation that commits two times, or with no audit record;
- secret disclosure through timing, memory, output, logs, or error behavior;
- memory unsafety, panics from hostile input, or unbounded resource use;
- security-relevant defects in the API, dependencies, build, or release integrity.

Report a defect of a primitive to [`rscrypto`](https://github.com/loadingalias/rscrypto/security/policy).

These are not vulnerabilities in `rsauthnz`:

- the use of the memory store or of an example in production;
- a policy, a limit, or a host setting that the application selects against its guide;
- defects in local tooling with no effect on users or artifacts;
- downstream code that breaks the documented API contract.

## Response and disclosure

The project acknowledges a report within 72 hours.
It then reproduces the issue, assesses its impact,
and coordinates a tested fix and an advisory when one is needed.
The default disclosure window is 30 days from the first report,
unless the project and the reporter agree privately on another timeline.

Reporters get credit in the advisory and the release notes, unless they ask to stay anonymous.

## Safe harbor

Good-faith research is welcome when it avoids privacy violations, data destruction,
service interruption, and access to third-party systems.
Do not exploit a vulnerability beyond what you need to show its impact.

The project does not intend to take legal action for research done and reported under this policy.
This statement cannot bind third parties.
