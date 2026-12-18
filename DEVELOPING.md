# Developing the provider

This guide covers setting the project up locally, how the code is organised, how to test it, and how to add functionality. For using the provider, see the [README](README.md).

- [Set up](#set-up)
- [Project layout](#project-layout)
- [How it works](#how-it-works)
- [Running and debugging](#running-and-debugging)
- [Testing](#testing)
- [Adding functionality](#adding-functionality)
- [Conventions](#conventions)
- [Releasing](#releasing)

## Set up

### 1. Install the tools

- [Go](https://go.dev/dl/) 1.26 or later
- [Terraform](https://developer.hashicorp.com/terraform/install) 1.5 or later, on your `PATH`. The tests drive the real `terraform` binary. If it's somewhere else, set `TF_ACC_TERRAFORM_PATH=/path/to/terraform`.
- `make`, `curl` and `python3`. `scripts/probe.sh` uses `python3` to read JSON.

### 2. Clone, build and run the tests

```sh
git clone <this repository> terraform-provider-verify
cd terraform-provider-verify
go mod download
make test
```

`make test` needs no tenant and no network access. It runs every test against an in-process mock of Verify and takes about 20 seconds. If it passes, your setup works.

### 3. Connect a test tenant (optional)

To run the acceptance tests or try changes against real Verify, create an API client in a **non-production** tenant (see [Getting started](README.md#2-create-an-api-client-in-verify) for the entitlements), then:

```sh
cp .env.example .env      # git-ignored; fill in tenant, client ID and secret
scripts/probe.sh          # read-only: checks credentials and which APIs the client can reach
```

`probe.sh` prints the HTTP status of each API the provider uses. A 403 means the API client is missing that entitlement.

### 4. Use your build in a Terraform configuration

```sh
make install                                    # builds and installs version 0.1.0 locally
cd examples/agent
set -a; source ../../.env; set +a
terraform init -upgrade                         # -upgrade picks up a rebuilt provider
terraform plan
```

If `terraform init` reports a checksum mismatch after a rebuild, delete `.terraform.lock.hcl` and run it again. To install under a different version, run `make install VERSION=0.2.0` and pin that version in `required_providers`.

## Project layout

```
main.go                          provider entry point (-debug for debuggers)
internal/
  client/                        HTTP client for the Verify REST APIs
    client.go                    auth (OAuth client credentials), retries, errors
    users.go groups.go           SCIM users and groups
    applications.go              applications, access (entitlements), attributes
    agents.go                    AI agent registry
    policies.go                  access policy lookup
  provider/                      Terraform resources and data sources
    provider.go                  provider config; registers resources and data sources
    *_resource.go                one file per resource
    data_sources.go              all data sources
    oidc_document.go             maps OIDC app settings <-> Verify's application JSON
    oidc_optional_blocks.go      the optional app blocks (token_exchange, ciba, ...)
    *_test.go                    tests (see Testing)
  verifytest/                    in-memory mock Verify tenant used by all tests
    testdata/                    server-side defaults captured from a real tenant
modules/oidc-app-vault/          module: OIDC app + access + credentials in Vault
examples/                        runnable configurations
scripts/probe.sh                 read-only API checks against the tenant in .env
```

## How it works

### Client (`internal/client`)

- `client.New` sets up an `oauth2` client-credentials token source. Tokens are fetched once and refreshed automatically.
- Every request goes through `Client.do`:
  - it sets `Accept` and `Content-Type` (SCIM endpoints use `application/scim+json`)
  - it retries 429/502/503/504 with backoff, honouring `Retry-After`
  - it decodes JSON responses
  - it turns any other non-2xx response into an `*APIError`.
- `client.IsNotFound(err)` is how resources detect objects deleted outside Terraform.
- `LockApplication(id)` serialises read-modify-write cycles on one application. Two resources write the same application document (the app and its agent link), and the update API replaces the whole document.

### Resources (`internal/provider`)

Resources use the [Terraform Plugin Framework](https://developer.hashicorp.com/terraform/plugin/framework). Each one has a model struct with `tfsdk` tags, a `Schema`, and `Create`/`Read`/`Update`/`Delete`/`ImportState`.

In `Read`, a 404 calls `resp.State.RemoveResource(ctx)`. Terraform then plans to recreate the object.

### OIDC applications are edited, not replaced

The application update API (`PUT /v1.0/applications/{id}`) replaces the whole document. To avoid wiping settings the provider doesn't model, `verify_oidc_application` never builds a document from scratch except on create:

1. **Update** fetches the current document as a `map[string]any`.
2. `apply(doc, spec)` in `oidc_document.go` changes only the managed fields.
3. The whole document is written back.
4. **Read** calls `extract(doc)` to turn the document back into an `oidcSpec`.

`oidcSpec` is plain Go with no Terraform types, so the mapping can be unit-tested directly. The resource converts between the Terraform model and `oidcSpec` in `toSpec`/`fromSpec`.

### Mock tenant (`internal/verifytest`)

`verifytest.New(t)` starts an `httptest` server that behaves like Verify for every API the provider uses. It's deliberately strict: it checks tokens, content types, unique names, page-size limits and Verify-specific rules. It also has hooks so tests can act like an administrator in the console:

| Hook | Use |
|---|---|
| `Seed*` | create objects directly (users, groups, apps, agents, policies) |
| `Edit*`, `Delete*`, `SetAccess`, `Assign` | change objects behind the provider's back (drift) |
| `FailNext`, `FailNextWithHeaders` | inject errors or rate limiting for the next N matching requests |
| `Requests`, `ResetRequests` | assert on exactly what the provider sent |
| `DenyAgentStatusChanges`, `DenyPolicyRead` | simulate an API client missing an entitlement |

## Running and debugging

| Command | What it does |
|---|---|
| `make test` | All tests against the mock |
| `make cover` | Same, with a coverage summary (`coverage.out`) |
| `make testacc` | Provider tests against the tenant in `.env` (`TF_ACC=1`) |
| `make sweep` | Deletes `tfacc-*` objects left in the tenant by interrupted test runs |
| `make install` | Builds and installs the provider for local Terraform use |
| `make fmt` | `gofmt` and `terraform fmt` |

Run a single test, or a group of them:

```sh
go test ./internal/provider -run TestAgentScenario -count=1 -v
go test ./internal/client -run 'TestAgent' -count=1 -v
set -a; source .env; set +a; TF_ACC=1 go test ./internal/provider -run TestAgentScenario -count=1 -v
```

To see the requests the provider makes, set `TF_LOG=DEBUG` when running `terraform plan` or `apply`.

**Using a debugger:** start the provider with `-debug`, e.g. under [Delve](https://github.com/go-delve/delve) with `dlv debug . -- -debug`. It prints a `TF_REATTACH_PROVIDERS=...` line. Export that in another shell, then run `terraform plan` there: Terraform uses the running provider, so breakpoints are hit.

## Testing

Tests are layered, and every layer uses the mock tenant:

| Layer | Files | What it covers |
|---|---|---|
| Unit | `internal/provider/oidc_document_test.go` | `apply`/`extract` round trips; unmanaged fields and flag types preserved |
| Client | `internal/client/*_test.go` | Token reuse, retries and backoff, cancellation, errors, exact SCIM PATCH operations, pagination |
| Lifecycle | `scenario_test.go`, `agent_test.go`, `oidc_blocks_test.go` | Full Terraform lifecycle: create, update, import, destroy, and an empty re-plan after each step |
| Drift, failure, validation | `mock_test.go`, plus the mock-only tests in the files above | Console edits reverted, deletes recreated, unmanaged settings kept, errors shown, nothing orphaned, bad input rejected before any API call |
| Guards | `agent_link_test.go` | Code paths a Terraform test step can't schedule, e.g. races between refresh and apply |

### Mock or real tenant: `target` and `mockTarget`

Every provider test starts with one of two helpers in `provider_test.go`:

```go
env := target(t)      // the mock by default; the real tenant when TF_ACC=1
env := mockTarget(t)  // always the mock; skipped when TF_ACC=1
```

- Use `target` for lifecycle tests that should also prove the behaviour against real Verify.
- Use `mockTarget` for tests that need mock hooks: drift, injected failures, inspecting requests.

Both return an `env` with `env.Provider` (the provider block to prepend to a configuration) and `env.Run(t, resource.TestCase{...})`. Against the mock, `env.Run` also checks that no `tfacc-*` object is left after destroy.

When a `target` test needs an API the test client may not be entitled to, call `env.requireAPI(t, "/v1.0/Agents?count=1", "AI agents")`. On a real tenant without access, the test is skipped with a clear message instead of failing.

### Rules for acceptance tests

Tests run against shared tenants, so:

- **Name every object with `randName("thing")`.** It returns `tfacc-thing-<random>`, so names are unique and `make sweep` can find leftovers.
- **Never update or delete objects the test didn't create.** To link to or read existing objects, seed them in the mock instead.
- **Create users with `notify_type = "NONE"`** so no emails are sent.
- **If a resource type can leak objects, add a sweeper** in `sweeper_test.go`. Sweepers must only delete names with `testPrefix`.

Before and after a live run against a tenant you share with others, it's worth snapshotting the existing objects read-only and comparing. That's how earlier changes confirmed that no existing agents, apps, users or groups were touched.

### Make sure a new test can fail

After writing a test for a safeguard, break the code it protects (comment out the check) and confirm the test fails, then restore the code. Several tests in this repository were checked this way. One safeguard turned out to be unreachable from a Terraform test step, which is why `agent_link_test.go` exists.

## Adding functionality

### The workflow

1. **Learn the real API, read-only.** Find the endpoint in the [API reference](https://docs.verify.ibm.com/verify/reference). Then read objects that already use the feature, with `scripts/probe.sh <app-id>` or `curl`. Real documents often differ from the reference: flags stored as strings, undocumented fields, paging quirks. Don't create or change anything yet.
2. **Add the client method** in `internal/client`, with tests against the mock. Use typed structs for small, stable APIs (users, agents) and `map[string]any` for documents that are replaced wholesale (applications).
3. **Teach the mock.** Make it behave the way the real tenant did in step 1, including its errors and quirks, and note them in the package comment.
4. **Add the resource or attribute** in `internal/provider`.
5. **Write tests:** a `target` lifecycle test (create, update, import), `mockTarget` drift tests, and validation tests.
6. **Run against a real tenant** with `make testacc`, then `make sweep`. If the real API surprises you, fix the code *and* the mock, so the surprise becomes a regression test.
7. **Document it:** update the README tables, add an example if useful, and run `make fmt`.

### Adding a field to `verify_oidc_application`

As a worked example, here is how `post_logout_redirect_uris` was added. Verify stores it in `providers.oidc.properties.additionalConfig.logoutRedirectURIs`.

1. Add a field to `oidcSpec` in `oidc_document.go`:
   ```go
   PostLogoutURIs []string
   ```
2. Write it in `apply` and read it in `extract`:
   ```go
   extra["logoutRedirectURIs"] = toAnySlice(s.PostLogoutURIs)          // apply
   PostLogoutURIs: strSlice(extra["logoutRedirectURIs"]),             // extract
   ```
3. Add it to the model and schema in `oidc_application_resource.go`:
   ```go
   PostLogoutRedirectURIs types.List `tfsdk:"post_logout_redirect_uris"`
   ```
   ```go
   "post_logout_redirect_uris": schema.ListAttribute{
       Description: "Where users may be sent after signing out.",
       ElementType: types.StringType,
       Optional:    true,
       Computed:    true,
       Default:     emptyList,
   },
   ```
4. Convert it in `toSpec` (`m.PostLogoutRedirectURIs.ElementsAs(...)`) and `fromSpec` (`stringList(s.PostLogoutURIs, diags)`).
5. Add it to the round-trip test in `oidc_document_test.go` and to a lifecycle test's state checks.
6. If the module should expose it, add a variable in `modules/oidc-app-vault`.

For a Verify flag, use `setFlag(m, key, value, asString)` rather than writing a bool directly. Verify stores many flags as `"true"`/`"false"`, and `setFlag` keeps whichever form the document already uses.

### Adding a group of optional settings

For settings that administrators may manage in the console, follow the pattern in `oidc_optional_blocks.go`: add a `SingleNestedAttribute` that is `Optional` without `Computed`, and a pointer field in `oidcSpec`.

- A `nil` pointer means "not managed": `apply` leaves those fields alone, and `optionalFromSpec` keeps the attribute null in state.
- Inner attributes can have defaults, which only apply when the block is set.
- Add a test like `TestBlocks_UnsetBlocksKeepConsoleSettings` proving that an unset block doesn't change console settings.

### Adding a resource

1. Add client methods and tests in `internal/client`.
2. Add `internal/provider/<name>_resource.go`. Copy the structure of a similar resource: `group_resource.go` for SCIM objects, `agent_resource.go` for objects updated with PATCH.
3. Register it in `Resources()` in `provider.go`.
4. Add the endpoints to the mock in `internal/verifytest/server.go`, plus `Seed`/`Edit`/`Delete` hooks.
5. Add tests (lifecycle with `target`, drift with `mockTarget`) and a sweeper if objects can leak.
6. Add a row to the README's resource table.

## Conventions

- **Never replace what you don't manage.** Update with PATCH where the API has it, and change only managed fields when an API replaces whole documents. Settings changed in the console must survive a Terraform update.
- **Optional + Computed + Default** for settings with a sensible default. Use **Optional + Computed with no default** (plus `UseStateForUnknown`) for values Verify assigns or that administrators control, such as agent `status` and `template_id`.
- **Authoritative lists are documented as such.** `verify_group.members` and `verify_application_access` remove entries added outside Terraform. Say so in the schema description.
- **Never take over objects owned by someone else.** For example, `verify_agent_application_link` refuses to relink an application that belongs to another agent.
- **Errors include the API's response.** `APIError.Error()` includes it, so pass `err.Error()` to `AddError` unchanged.
- **Comments explain why, not what.** Especially Verify quirks, for example "Verify always creates agents as UNDER_REVIEW".
- **Format before committing:** `make fmt`, and `go vet ./...` must pass.

## Releasing

Releases go to the [Terraform Registry](https://registry.terraform.io/providers/samchinellato/verify) as `samchinellato/verify`. Every merge to `main` releases a new version. `.github/workflows/release.yml` runs the tests, checks that `docs/` is up to date, tags the next version and runs GoReleaser (`.goreleaser.yml`). GoReleaser builds every platform, writes the `SHA256SUMS` file, signs it with the release GPG key and creates a GitHub release. The Registry picks up new GitHub releases by itself.

- **Version:** a patch bump by default (`v0.2.1` → `v0.2.2`). Put `[minor]` or `[major]` in the PR title to bump that part instead. To release by hand, use **Actions > Release > Run workflow** and pick the bump, or push a `v*` tag yourself to release that exact version.
- **Docs:** run `make docs` and commit the result in the same PR. The Registry renders `docs/` from the tagged commit, and the release fails if they're out of date. The doc text comes from the schema `Description`s and from `examples/provider/provider.tf`.
- **Failures:** nothing is released if the tests or the docs check fail. If a run fails after it tags the release, re-run it and it releases the same tag.

To try the build without publishing, run `go run github.com/goreleaser/goreleaser/v2@latest release --snapshot --clean --skip=sign`. The output lands in `dist/`.

The workflow needs two repository secrets: `GPG_PRIVATE_KEY` (the ASCII-armored private key) and `PASSPHRASE`. The matching public key must be in the Registry under **User Settings > Signing Keys**, or the Registry rejects the release. The key must be RSA or DSA.
