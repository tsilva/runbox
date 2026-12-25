# Runbox

## Accepted scope

Runbox is an optional, provider-neutral runner named `runbox`. Keep one
maintained repository file, `.runbox.yaml`. Agents read it and invoke reviewed
profiles externally for agent-operated secret access. Ordinary application
commands, package scripts and end-user setup must work without Runbox. Keep
domain logic in the application and only essential agent routing and security
guidance in consumer docs.

Runvault is the default broker for new proxy profiles. Explicit Infisical Agent
Vault profiles and previously approved releases retain their reviewed routes.
Only a reviewed host runtime may select an executable, issuer socket and CA.
An unavailable broker must fail closed. Keep provider adapters independent
of execution policies. Translate approved options into native CLI arguments
without a second native YAML file. Retain source metadata without retrieving
secret values.

Ordinary commands use placeholders, scoped process-local proxy sessions, a
pinned instance and CA, bounded TTL and native revocation. They never renew
keys, fetch raw credentials or widen service permissions. The separate
privileged renewal broker consumes the same configuration and preserves its
registered scope and schedules. Trusted local approval binds configuration,
runtime and relevant source integrity. Repository configuration cannot
approve itself.

An explicit neutral executor may isolate authenticated API calls in workflows
that also collect public data. Keep payloads in bounded pipes. Enforce the
selected account, routes and existing domain write boundaries before forwarding.
Applications must never discover a personal runner or executor automatically.

## Fleet migration

Follow the [migration guide](docs/migration.md) for pilot boundaries, order and
verification. Inventory every configured repository and local service, including
active secret access beyond the original inventory. Preserve existing consumers
until their own cutover. Replace duplicate credential wrappers with Runbox
without weakening service scope or protections. Consolidate native and broker
configuration in `.runbox.yaml`. The maintained inventory determines completion.
No `.infisical.yaml` or `.infisical.*.yaml` may remain in scope.

Exclude archived repositories unless the owner currently authorizes a named
operation. Keep them archived. Hosted CI and production secret injection are
outside this migration. Discuss any expansion with the owner first.

Protect concurrent work, active applications, scheduled jobs, reviewed session
lifetimes and remote workloads. Controller cleanup must never revoke an admitted
detached worker. Preserve trusted provisioning, renewal, Git authentication and
managed SSH policies. Compatibility links may use owner-reviewed metadata
without copying wrapper code.

Verify each route's source, scope, actual client, activation and bounded
read-only online access. Metadata or preparation alone cannot establish
coverage. Report unsupported transports, unavailable upstreams and missing
authorization explicitly. Never fall back to raw credentials, alternate logins
or automatic trust renewal.

## Profile safeguards

Every configured profile has a bounded read-only online service check. Adding a
check must preserve ordinary command behavior, scopes, required sandboxes and
existing jobs; a write-capable command is verified without performing its writes.

A declared working-directory target may update existing owner-controlled
application data strictly beneath an approved repository subtree. Require
canonical paths, ownership and no group/other write access; preserve its current
mode. Existing private-output and read-only-input rules retain their defaults.

Shared S3 checks may verify declared bucket access through separately reviewed
loopback signing adapters with placeholder-only SDK credentials. They perform
only fixed HEAD requests, never object listing, content reads, writes, source
discovery or retries. Adapter scope, actual-client write compatibility and live
activation remain separate verification requirements.

## Renewable daemon sessions

Explicitly approved fixed HTTPS daemons may opt into finite session rotation.
A shared authenticated loopback CONNECT relay selects a fresh lease for new
connections while established tunnels drain on their original lease. Native
session lifetimes and service scope remain unchanged; no service keys are read.
Every replacement requires unchanged approved configuration, source, runtime,
public CA and release, followed by its configured read-only verification.

Rotation failure or approval drift denies new connections without restarting the
application or replaying requests. Existing tunnels retain only their original
finite lifetime. Owned daemon leases are revoked after draining or shutdown;
detached workers retain their separate admission and ownership rules.
System sleep must not extend a lease's local expiry or postpone renewal past
its server expiry. Either elapsed-time or wall-clock bounds can shorten access.

## Browser-public configuration

An explicitly selected `infisical-public-config` mode may retrieve named
browser-public settings from an approved Secret Manager source and supply them
to an exact, source-pinned local command through its process environment. This
mode intentionally exposes public browser configuration to the application and
browser. It is separate from Agent Vault and is never an authentication fallback.

Require explicit browser-public classification, public-prefixed variable names,
bounded format checks and lifetime, pinned native CLI/source trust and the same
owner-only configuration/runtime/source/release approvals as other profiles.
Fetch only selected settings with imports, expansion, recursion and personal
overrides disabled. Validate the complete set before starting the child. Keep
values out of argv, files, approval records and logs; sanitize errors and child
output. Reject broad command policies, inherited credentials and proxy/session
composition. Offline checks do not fetch; online checks read and validate only
the declared settings and report safe counts. Application commands remain
independent of Runbox. Existing credential-proxy routes retain their policies.

## Desktop MCP proxy

Sentry and Waxon use one Runbox MCP proxy implementation with separate reviewed
service configurations and credential scopes. Each configuration supplies a
tool catalog and local argument rules. Startup, discovery and locally rejected
calls run offline without requesting an Infisical session.

An allowed call requests a scoped session from its approved broker without interactive login,
connects only to the selected upstream, verifies its live tool contract and
forwards the call once. Runbox revokes its session when the call completes.
An expired or missing login returns a sign-in-required error. The adapter
remains available for local discovery and a subsequent explicit tool call.
Sentry keeps its tool, region and issue-status restrictions. Waxon keeps its
reviewed tool allowlist and input schemas.

The explicit online check may initialize and list tools to verify the deployed
contract. It performs no upstream tool calls.

## Bundled profile templates

A profile may use `uses` and `with` to select `sentry-reader@1` directly in
`.runbox.yaml`. The built-in template owns the command, session lifetime and
sandbox. Its closed inputs preserve each project's read grant and source pins.
Each operator supplies their own protected account metadata on the host.
Approval binds the resolved policy as well as the YAML and release. Inline
profiles keep their existing approval format. Remote templates remain deferred.

A separate `sentry-writer@1` profile uses a dedicated Agent Vault credential and
requires explicit profile selection. It verifies one issue belongs to the selected
project before sending a status or assignment update for that issue alone. It uses
a fixed read-only online check and never retries a write. Reader profiles retain
their read-only access.

## Deferred

Additional secret stores behind Runvault and new sandbox engines remain future extensions.
Unsupported transports need compatibility review and must fail explicitly without
raw-key injection or broadened permissions.
