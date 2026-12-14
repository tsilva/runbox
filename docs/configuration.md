# Configuration

Runbox reads one `.runbox.yaml` at the Git root, or the selected directory for a
non-Git service. It is data, never privileged repository code. Unknown fields,
duplicate keys, aliases, explicit YAML tags, unsupported providers and invalid
scopes fail explicitly. Profiles may select a bundled template with `uses`.

| Top-level field | Meaning |
| --- | --- |
| `version: 1` | Required schema version |
| `profiles` | Named inline or templated runnable policies |
| `default` | Required when runnable profiles exist |
| `bindings` | Optional source inventories; these grant no runnable access |
| `brokers` | Optional metadata validated by the separately installed trusted renewal broker |

`runbox run -- COMMAND ...` selects a unique profile matching the command and
argument policy. Ambiguous matches require `--profile NAME`; `check` uses the
default unless one is selected. Metadata-only configurations have no runnable
profile and cannot authenticate a command.

Retired `.access.toml`, `.access.local.toml`, `.infisical.yaml`, broker sidecars
and native `.infisical.json` conflict with a completed migration. They are not
merged or used as fallbacks. Keep personal configuration ignored locally when
other contributors do not need it; ordinary app commands should remain independent.

## Use the bundled Sentry reader

The [Sentry reader template](../runbox/resources/templates/sentry-reader-v1.yaml)
ships in the Runbox archive. Select it directly in `.runbox.yaml`:

```yaml
version: 1
default: sentry
profiles:
  sentry:
    uses: sentry-reader@1
    with:
      sentry_project: example
      vault_bundle: example-sentry-read
      infisical_source_project: 11111111-2222-4333-8444-555555555555
      pinned_files:
        - scripts/sentry-issues.mjs
```

After installing Runbox, create `~/.config/runbox/sentry-reader.json` with
mode 0600. Replace these examples with metadata for your own provisioned
Agent Vault and Sentry accounts:

```json
{
  "vault_instance": "https://app.infisical.com",
  "vault_project": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
  "vault_proxy": "127.0.0.1:8283",
  "source_environment": "dev",
  "source_path": "/",
  "sentry_org": "example-org"
}
```

Use an existing project-scoped read bundle and a local
`scripts/sentry-issues.mjs` reader, plus any local files it imports. The
template fixes the adapter, probe, sandbox, and session duration. Only the four
inputs shown above are accepted under `with`. Account settings are metadata.

Approve the profile using your reviewed runtime JSON, then use the usual
offline `runbox --profile sentry check`. Approval binds the repository YAML,
the bundled template through the release hash, and the resolved profile,
including effective local settings. Review and reapprove any effective change.
Template resolution uses installed files only. Repository and URL references
are unsupported.

## Use the bundled Sentry writer

`sentry-writer@1` uses the same protected account metadata as the reader.
Select it with the Sentry project and a dedicated Agent Vault access bundle:

```yaml
profiles:
  sentry-write:
    uses: sentry-writer@1
    with:
      sentry_project: example
      vault_bundle: example-sentry-write
```

In Agent Vault, give the writer bundle only the reviewed Sentry HTTP service.
Limit it to GET and PUT on `/api/0/projects/<org>/<project>/issues/` at
`sentry.io`, with a separate issue-write credential. Give the Sentry token
`event:read` and `event:write` for issue lookup and updates. Only the Runbox
writer sends the request body and the single issue ID. Use a separate bundle
from the reader and release jobs.

Approve the writer profile with its reviewed Node runtime. Check it with
`runbox --profile sentry-write check --online`, which only performs a bounded
read. Each write requires the explicit profile and the issue's Sentry short ID:

```sh
runbox --profile sentry-write run -- sentry-issue-write EXAMPLE-1 status resolved
runbox --profile sentry-write run -- sentry-issue-write EXAMPLE-1 assign team:123
```

The other supported statuses are `unresolved` and `ignored`. Assignments take
an explicit Sentry user or team ID. If an update cannot be confirmed, check the
issue before trying again.

## Profiles and source inventories

Each profile requires `provider`, `session`, `environment` and `execution`.
The separate browser-public mode below has a narrower schema; the Agent Vault
rules in the following sections remain unchanged.
Optional `http`, `services`, `probe` and `ready` add reviewed behavior. `ready: false`
blocks ordinary execution before authentication; it does not establish that an
upstream route works merely because its metadata parses.

Omitting `provider.type` selects `runvault`. An explicit `type: runvault` does
the same. Use `https://app.infisical.com` as the compatibility origin. A local
Runvault issuer authenticates the launcher through its private Unix socket.
Its policy must match the selected project, bundle, proxy, CA and lifetime.
Native login profiles, delegated workers and SSH tunnels require their own
explicitly supported provider. An unavailable issuer stops the command.

Existing `type: infisical` profiles retain the native CLI, with `instance`, `project-id` and
`access-bundle`. The instance is an HTTPS origin. The project identifies Agent
Vault. Optional `source` retains a different Secret Manager `project-id`,
`environment` and absolute `secret-path`; it never authorizes retrieving values.
Optional `login-profile` selects the existing native CLI login profile;
`no-mcp-servers: true` retains an existing MCP-disabled session policy.
Runbox passes explicit native CLI flags and writes no native configuration file.
`native-config` renders the metadata view only.

A `bindings` entry uses `type: infisical`, `instance` and `source`, with optional
`description`, `variables`, `administration-only` and `branch-environments`.
Historical inventories may omit an unknown environment or path; runnable provider
sources must be complete. Inventory-only legacy `/api` instance prefixes are
preserved as metadata. An unbound inventory uses `type: unconfigured` with its
description and variable names, without a source or instance. `runbox bindings`
prints these validated inventories as JSON without authenticating.

`brokers` contains named renewal definitions. The trusted broker validates its
closed provider schema, identities, scopes, lifetimes and registered destinations.
Runbox does not renew credentials or turn broker metadata into ordinary access.

`gmail-user-oauth` metadata declares `consumer-profile`, `infisical` and `gmail`.
The separately installed broker validates both existing OAuth records, exact
client/account/scope, finite expiry and exclusive read-only destination before
renewal. Compose sources permit identity checks only. Declaring this metadata
does not approve the source or make a command runnable.

`vercel-cli-oauth` metadata likewise requires `consumer-profile`, `infisical`
and `vercel`. Its separately reviewed broker owns native CLI OAuth renewal;
declaring the metadata grants no runnable access or automatic renewal.

Repository `gcp-impersonation` definitions can likewise select an explicit
`consumer-profile` alongside `infisical` and `google`. This form uses a dedicated
Agent Vault destination and matching named source binding; the broker checks the
consumer HTTP origin, placeholder and routes against that destination. It permits
explicitly reviewed GET/POST Google API scopes, retaining the 600–900 second leaf
lifetime. Legacy Google definitions keep their original closed read-only schema.
Neither form authorizes borrowing or widening another profile's source or grant.

## Session and public environment

`session` requires a loopback `proxy` and bounded `ttl` between `1m` and `8h`.
Use the existing reviewed lifetime. Longer app or worker sessions are not a
reason to extend unrelated profiles. Optional reviewed `tunnel` and `worker`
settings are described in [execution](execution.md). An opt-in fixed HTTPS daemon
may declare `renewal: {renew-before: 15m, max-connections: 64}`. Its unchanged
finite TTL must be at least `10m`; the renewal margin must be at least `3m` and
at most half the TTL. Connections are bounded from 1 to 256. All replacement
leases require the same protected approval and a successful configured read-only
probe. This rotates session capabilities, never service credentials.

`environment` contains strings only: public settings and public placeholders.
Service credential variables require values ending in `_placeholder`. The
explicit public controls for disabled implicit Hugging Face credentials and
Clerk development configuration are validated separately. Real service keys,
passwords, private keys and OAuth tokens never belong here or in runtime JSON.

The parent starts from a clean environment. Proxy capabilities remain local to
the bounded native session; they must not be printed, saved, placed in command
arguments or exported into shell startup files. Public path substitutions resolve
only from approved runtime metadata. `{ca-base64}` encodes the reviewed public CA,
never its private key.

## Machine runtime and approvals

Keep the runtime JSON outside the checkout and owner-only. Both brokers require
`ca-file` and `ca-fingerprint`. Runvault requires the absolute `runvault`
executable and `runvault-socket` path under a private directory. Native Infisical
profiles require the `infisical` executable instead. A runtime cannot contain
both. Offline verification checks the pins without opening the socket.
Optional fields are:

| Field | Verification |
| --- | --- |
| `python`, `python-root`, optional `venv` | Interpreter hash and canonical runtime relationship |
| `node` | Executable hash |
| `binaries: {name: path}` | Named executable hashes |
| `files: {name: {path, private?}}` | Canonical file hashes and required ownership/permissions |
| `directories: {name: {path, private?, integrity?}}` | Canonical directory identity, owner and mode; opt-in complete tree hash for private SDKs |
| `imports: [path]` | Approved Python dependency roots and directory identities |
| `integrity-files: [path]` | Explicit external SDK or installed-program file hashes |
| `path: [directory]` | Reviewed canonical directories prepended to child PATH; contents are not implicitly attested |

Named files, directories and binaries provide `{name}` substitutions; reserved
names and collisions are rejected. `macos-staging` also requires `venv`, with
`python` at `VENV/bin/python` resolving into `python-root`.

Set `private: true` and `integrity: true` for a dedicated immutable SDK
directory. Runbox checks every file and directory, including additions,
removals, modes, and file contents. Symlinks, nonregular files, and entries
accessible to other users are rejected. A runtime may pin up to four trees,
each bounded to 16,384 entries and 512 MiB. Keep caches, generated files and
writable application state outside these SDK directories. Directory entries
without `integrity: true` continue to pin the directory identity only.

Owner-only approvals under `~/.config/runbox/approvals` bind the canonical root,
profile, complete YAML, selected source files, runtime, CA, archive, policy and
shared resources. `approve` is explicit trusted administration after reviewing
changes, never an automatic response to drift. A copied checkout or worktree
needs its own approval. Installing a new release preserves existing approvals:
ordinary commands first select their approved protected release, then validate it.
Missing releases or failed checks never trigger another credential route.

## Checks and command links

`runbox check` is offline. `check --online` executes only the configured bounded
read-only probe. Built-in HTTP probes support model catalogs, explicit JSON
identity/status assertions or status-only GETs that discard bodies. Optional
`http.additional-probes` are existing exact GET routes whose bodies are also
discarded. A built-in Python command probe can report which request failed by
number. The primary GET is request 1, followed by the additional GETs in their
declared order. Other reviewed clients can provide a fixed `probe-argv`. Their code
and runtime must remain pinned. Successful output contains only the safe result
schema, with optional model/item counts, never provider bodies or capabilities.

Optional profile `probe: {execution: ..., http: ...}` supplies a separate
online-check policy using the existing complete command-execution and HTTP
schemas; `http` is optional. `check --online` selects it after verifying the
original profile's approval. Ordinary `run` and command selection keep their
original policies, including unrestricted `sandbox: none` commands. A probe
cannot override the provider, source, environment, session or services, and
retains required OS sandboxing. Its fixed `probe-argv`, source integrity and
runtime are reviewed in the same approval. Interactive inputs, outputs, handoffs
and readiness operations are unsupported in this check policy. Domain SDK checks
may use a pinned entrypoint with fixed `client.probe-arguments`.

For a write-only HTTP route, the shared
`runbox.service_probes:agent_vault_http_scope` entrypoint can verify its
provisioned grant. Supply the exact bundle name, host, method and path prefix
followed by one or more injected header names. The entrypoint reads the Agent
Vault session catalog through the existing proxy and checks for one ready HTTP
service with that scope and exact header names. It issues no request to the
upstream host. Upstream credential validity requires a separate provider check.
[Agent Vault session catalog reference](https://infisical.com/docs/api-reference/endpoints/agent-vault-sessions/list-session-services)

An HTTP probe may set a fixed `probe-query` that exactly matches an entry in
that GET route's `queries`. It changes only the check URL; it does not grant new
queries or authorize writes. Every probe must test service access rather than
merely confirm that a placeholder or proxy variable exists.

Compatibility commands can be hard links to the identical shared launcher:

```sh
runbox --repo /absolute/checkout --profile reader link /absolute/bin/read-data \
  --command your-command
```

The owner-only command registry records the target root, profile, fixed prefix
and launcher hash. Optional `--strip-prefix` accepts an exact JSON argument prefix;
`--rewrite-first` accepts a JSON pair. They preserve existing callers without
copied wrapper code. Every invocation still checks the target's existing approval.
Links do not approve configuration, broaden arguments or create service access.

Compatibility links that must retain a JSON stdin protocol can declare
`--stdin-dispatch` as reviewed JSON: `max-bytes`, a key `path`, scalar `equals`,
matching `profile`, matching `timeout`, `otherwise-timeout`, integer-record
`output-field` and `max-output-bytes`. The default link profile handles other
values. Both profiles must already pass approval checks. The dispatcher rejects
malformed/duplicate-key or oversized JSON before authentication, forwards the
exact bytes in memory, enforces the selected timeout and response bound, and
emits exactly one matching response record. No payload file or shell command is
created. This compatibility layer does not authorize the request's content.

## Explicit Node service composition

See also the independent [browser-public mode](#browser-public-configuration)
for configuration that the application and browser must receive directly.

A shared `node-http` or `node-next` client can combine reviewed services without
repository modules importing Runbox. An additional HTTP route declares all three
fields together: exact `origin`, `credential-header` and public `placeholder`.
Its placeholder must also appear in the profile environment. Only HTTPS or
explicit loopback HTTP origins are supported; wildcard hosts, origin path
prefixes, credential-bearing URLs and forwarded-host overrides are rejected.
The guard keeps each service's authentication header isolated and rejects mixed
credentials before transport. Python and unsupported clients reject these
Node-only route overrides. Required network/sandbox rules remain independent.

## Browser-public configuration

Select `provider.type: infisical-public-config` only for values intentionally
exposed to browsers. This mode reads the exact approved Secret Manager settings
into memory and passes them to a fixed local command's process environment.
It creates no Agent Vault session and is never selected after another provider
fails. It does not conceal these values from the application or browser.

```yaml
version: 1
default: browser-development
profiles:
  browser-development:
    provider:
      type: infisical-public-config
      instance: https://app.infisical.com
      classification: browser-public
      source:
        project-id: 11111111-1111-4111-8111-111111111111
        environment: dev
        secret-path: /maps
      variables:
        VITE_GOOGLE_MAPS_API_KEY:
          pattern: 'AIza[A-Za-z0-9_-]{35}'
        VITE_GOOGLE_MAPS_MAP_ID:
          pattern: '[a-f0-9]{16,32}'
    session:
      ttl: 2h
    environment: {}
    execution:
      sandbox: none
      command: node
      argv: ['{node}', '{repo}/web/dev.mjs']
      arguments: [['--port', 'auto']]
      integrity:
        files: [web/dev.mjs, web/package.json, web/pnpm-lock.yaml]
```

Only `VITE_`, `NEXT_PUBLIC_` and `PUBLIC_` variable names are accepted, with up
to sixteen individually reviewed flat format patterns. Classification and names
are declarations requiring human review; they cannot prove a value is safe to
publish. Keep service secrets on their original credential-proxy routes.

The runtime retains its existing CLI, public CA and release integrity checks.
Also declare `files.source-ca.path` as the canonical public CA bundle for native
source HTTPS; it is hash-pinned in the approval and provided as `SSL_CERT_FILE`.
The native CLI uses the specified instance/project/environment/folder and optional
login profile. Imports, expansion, recursion and personal overrides are disabled.
Ambient credentials and proxy settings are not inherited. Each read is limited
to thirty seconds/4096 bytes, and the complete source read to sixty seconds.
All values must pass their format checks before the application starts.

Commands require an exact argument allowlist, an approved executable substitution
and nonempty source-integrity pins. The initial implementation supports an
explicit `sandbox: none` fixed command only. Required-sandbox profiles cannot be
converted as a fallback. Additional environment fields, unrestricted commands,
proxy policies, services, tunnels, workers, renewal, staging and arbitrary probes
are rejected. The selected command must be reviewed to keep public values out
of persistent build outputs, environment files, caches and logs.

`approve` binds the same canonical checkout, complete configuration, runtime,
source, public CA and protected release as other profiles. `check` is offline;
`check --online` reads/validates only the selected settings and reports a safe
item count. It does not start the application or establish browser API access.
`run` rereads the settings, verifies unchanged approval before every read and
before launching, redacts values from output and bounds the owned process by the
reviewed TTL (one minute to eight hours). Cancellation uses the shared process
cleanup. No key renewal, secret export or automatic approval occurs.
