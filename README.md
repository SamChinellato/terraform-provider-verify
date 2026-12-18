# terraform-provider-verify

A Terraform provider for IBM Verify SaaS. Use it to manage users, groups, OpenID Connect applications and AI agent identities as code.

- [Getting started](#getting-started)
- [What you can manage](#what-you-can-manage)
- [Examples](#examples)
- [Development](#development)

## Getting started

### 1. Prerequisites

- [Terraform](https://developer.hashicorp.com/terraform/install) 1.5 or later
- [Go](https://go.dev/dl/) 1.26 or later, to build the provider
- An IBM Verify SaaS tenant where you can create API clients

### 2. Create an API client in Verify

In the Verify admin console, go to **Security > API access > Add API client**. Choose the client credentials grant and give the client the entitlements for what you plan to manage:

| To manage | Entitlement |
|---|---|
| OIDC applications and who can use them | **Manage application lifecycle** (`manageAppAccessAdmin`) |
| Users and groups | **Manage users and groups** (`manageUserGroups`) |
| AI agents | **`writeAgents`**, plus **`manageAgentStatus`** to set an agent's status |
| Access policy lookups by name | **`readAccessPolicies`** |

Note the client ID and secret.

### 3. Build and install the provider

The provider is published to the Terraform Registry as `samchinellato/verify`, so `terraform init` downloads it for any configuration that sets `source = "samchinellato/verify"` in `required_providers`. To use a local build instead, `make install` builds it and puts it in Terraform's local plugin directory (`~/.terraform.d/plugins`), where `terraform init` finds it with no extra configuration:

```sh
git clone git@github.com:SamChinellato/terraform-provider-verify.git
cd terraform-provider-verify
make install
```

### 4. Provide your credentials

The provider reads three environment variables. Copy `.env.example` to `.env` (it's git-ignored), fill it in, and load it:

```sh
cp .env.example .env    # then edit .env
set -a; source .env; set +a
```

```sh
VERIFY_TENANT=mytenant.verify.ibm.com   # hostname only, no https://
VERIFY_CLIENT_ID=...
VERIFY_CLIENT_SECRET=...
```

`VERIFY_CLIENT_ID` and `VERIFY_CLIENT_SECRET` are the credentials if a Verify API Key. 

Refer to the following table to select the required entitlements when generating an API Key:

| Feature | Console name | Entitlement ID | Needed for |
|---|---|---|---|
| OIDC applications | Manage application lifecycle | `manageAppAccessAdmin` | `verify_oidc_application`, `verify_application_access`, `verify_agent_application_link` (links are stored on the app), claim attribute lookup |
| Users and groups | Manage users and groups | `manageUserGroups` | `verify_user`, `verify_group`, the `verify_user` / `verify_group` data sources, and giving specific users or groups access to an app |
| AI agents | Write agents | `writeAgents` | `verify_agent`: create, update, delete, tags, owners, external IDs |
| Agent status | Manage agent status | `manageAgentStatus` | Setting `status` on `verify_agent` (e.g. `ACTIVE`). `writeAgents` alone can't change status. |
| Access policy lookup | Read access policies | `readAccessPolicies` | The `verify_access_policy` data source only. Referencing a policy by ID doesn't need it. |
| Access policies | Manage access policies | `manageAccessPolicies` | `verify_access_policy` (resource) |
| RAR types | Manage authorization detail types | `manageAuthDetailTypes` | `verify_authorization_detail_type` |
| CEL attributes | Manage attribute sources | `manageAttributes` | `verify_custom_attribute` |
| Playbooks | Manage flows | `manageFlows` | `verify_playbook` |
| Event types | Manage event types | `manageEventTypes` | `verify_event_type` |
| Key service secrets | Manage secrets | `manageSecrets` | `verify_keyservice_secret` |
| Receiver streams | Manage SSF receiver stream | `manageSsfReceiverStream` | `verify_signal_stream` |
| STS token types | Manage STS clients and token types | `manageSTSClients` | `verify_token_type` |

You can set `tenant`, `client_id` and `client_secret` in the `provider "verify"` block instead, but keep the secret out of version control.

### 5. Write a configuration

In a new directory, create `main.tf`:

```hcl
terraform {
  required_version = ">= 1.5"
  required_providers {
    verify = {
      source = "samchinellato/verify"
    }
  }
}

provider "verify" {}

resource "verify_group" "analysts" {
  name = "analysts"
}
```

### 6. Initialise and apply

```sh
terraform init    # finds the locally installed provider
terraform plan    # shows what will be created
terraform apply
```

After you rebuild the provider with `make install`, run `terraform init -upgrade` so Terraform picks up the new build. If `init` reports a checksum mismatch, delete `.terraform.lock.hcl` and run it again.

To remove everything the configuration created, run `terraform destroy`. Terraform only touches objects in its own state, never other objects in the tenant.

## What you can manage

### Resources

| Resource | What it manages |
|---|---|
| `verify_user` | A Cloud Directory user. Passwords are never managed: with `notify_type = "EMAIL"` (the default), Verify emails the user a one-time password. |
| `verify_group` | A group and its full member list. |
| `verify_oidc_application` | A custom OpenID Connect application: grant types, redirect and post-logout URIs, PKCE, client authentication, token format and audiences, claims, and optional agentic settings (see below). Verify generates `client_id` and `client_secret`. |
| `verify_application_access` | Who may use an application: all users, or specific users and groups. |
| `verify_agent` | An AI agent identity in the agent registry. |
| `verify_agent_application_link` | Links an OIDC application to an agent, for example as the client the agent authenticates as. |
| `verify_token_type` | An STS token type: an external JWT issuer (for example an AWS account's outbound identity tokens, or Google service account ID tokens) that Verify accepts in a token exchange, and how it maps the token's subject to an agent's external ID. Import by name. |

### Data sources

| Data source | Looks up |
|---|---|
| `verify_user` | A user by user name |
| `verify_group` | A group by name |
| `verify_access_policy` | An access policy by name (needs `readAccessPolicies`) |

### Optional application settings

`verify_oidc_application` has optional blocks for token exchange and agent flows. Each block is managed only when it's set. If you leave it out, the provider doesn't change or report those settings, so you can keep configuring them in the console.

| Block | Purpose |
|---|---|
| `access_policy` | Access policy, optionally also applied to API grants such as `token_exchange` |
| `client_groups`, `introspect_authorization` | Which clients may exchange or introspect each other's tokens |
| `token_exchange` | Token types, whether an actor token is required, `may_act` checking, actor CEL criteria |
| `authorization_details` | Rich authorization request (RAR) detail types, e.g. `vault:path_access` |
| `ciba` | Backchannel approval on another device, e.g. a push notification. Also add `ciba` to `grant_types`. |

### Behaviour to know about

- **Settings the provider doesn't model are kept.** An application update reads the current document, changes only the managed fields and writes it back.
- **Agent status:** Verify creates agents as `UNDER_REVIEW`. If you set `status`, the provider enforces it. If you leave it out, an administrator's approval in the console is never reverted.
- **Agent links are a separate resource** so Terraform removes them before deleting an agent, which Verify otherwise refuses. A link never takes over an application already linked to another agent.
- **Access is authoritative:** `verify_application_access` removes users and groups that were added in the console.
- **An application's own client ID as its audience:** set `include_client_id_in_audiences = true`. The client ID only exists after creation, so the provider adds it in a follow-up update.
- **Secrets are in state:** the client secret is stored in Terraform state. Use an encrypted, access-controlled backend.

### Module

[`modules/oidc-app-vault`](modules/oidc-app-vault) creates an OIDC application and its access settings, and writes the client credentials to Vault KV v2. It passes `terraform validate` but hasn't yet been run against a real Vault.

## Examples

Each example below has been applied against a real Verify tenant, either in the acceptance tests or by hand. Complete, runnable versions are in [`examples/`](examples).

### Users, groups and a sign-in application

Two users, two groups, and an application users sign in to with the authorization code flow and PKCE. Group IDs are added to the tokens as a `groups` claim.

```hcl
resource "verify_user" "claire" {
  user_name   = "claire"
  given_name  = "Claire"
  family_name = "Analyst"
  email       = "claire@example.com"
}

resource "verify_user" "dave" {
  user_name   = "dave"
  given_name  = "Dave"
  family_name = "Analyst"
  email       = "dave@example.com"
}

resource "verify_group" "readonly" {
  name    = "analyst-readonly"
  members = [verify_user.claire.id]
}

resource "verify_group" "actions" {
  name    = "analyst-actions"
  members = [verify_user.dave.id]
}

resource "verify_oidc_application" "console" {
  name                      = "circuit-breaker-console"
  application_url           = "https://agent.example.com/console/"
  redirect_uris             = ["https://agent.example.com/callback"]
  post_logout_redirect_uris = ["https://agent.example.com/console/"]
  grant_types               = ["authorization_code"]
  require_pkce              = true
  client_auth_method        = "client_secret_basic"
  access_token_format       = "jwt"
  audiences                 = ["https://mytenant.verify.ibm.com/oauth2/token"]

  id_token_claims     = [{ name = "groups", source = "groupIds", update_on_refresh = true }]
  access_token_claims = [{ name = "groups", source = "groupIds", update_on_refresh = true }]
}

resource "verify_application_access" "console" {
  application_id = verify_oidc_application.console.id
  all_users      = true
}

output "console_client_id" {
  value = verify_oidc_application.console.client_id
}
```

The full runbook, including Vault, is in [`examples/circuit-breaker`](examples/circuit-breaker).

### A token exchange application whose audience is itself

An application with no sign-in page that receives on-behalf-of tokens, with its own client ID as the access token audience:

```hcl
resource "verify_oidc_application" "executor" {
  name                           = "circuit-breaker-executor"
  grant_types                    = ["token_exchange"]
  access_token_format            = "jwt"
  include_client_id_in_audiences = true

  id_token_claims     = [{ name = "groups", source = "groupIds", update_on_refresh = true }]
  access_token_claims = [{ name = "groups", source = "groupIds", update_on_refresh = true }]
}

resource "verify_application_access" "executor" {
  application_id = verify_oidc_application.executor.id
  all_users      = true
}
```

### An AI agent and its identity client

An agent, and the application it authenticates as. With `purposes = ["agent_id"]`, tokens issued to the application carry the agent's ID as the subject.

```hcl
resource "verify_agent" "assistant" {
  display_name = "course-assistant"
  description  = "Answers course questions for the signed-in user"
  tags         = ["courses"]
  status       = "ACTIVE" # omit to leave approval to an administrator
}

resource "verify_oidc_application" "runtime" {
  name                      = "course-assistant-runtime"
  grant_types               = ["client_credentials"]
  redirect_uris             = ["http://localhost:8080"]
  post_logout_redirect_uris = ["http://localhost:8080"]

  id_token_claims     = [{ name = "groups", source = "groupIds", update_on_refresh = true }]
  access_token_claims = [{ name = "groups", source = "groupIds", update_on_refresh = true }]
}

resource "verify_agent_application_link" "runtime" {
  agent_id       = verify_agent.assistant.id
  application_id = verify_oidc_application.runtime.id
  purposes       = ["agent_id"]
}

output "agent_id" {
  value = verify_agent.assistant.id
}
```

To link another application, such as a token exchange client, add another `verify_agent_application_link` with no `purposes`.

### An agentic token exchange client, limited to one group

A token exchange client that requires the agent's own token as the actor, shares a client group with its other clients, accepts a RAR detail type, can ask the user to approve on their phone, and applies an access policy to exchanges. Only members of one group, plus one named user, may use it.

```hcl
resource "verify_group" "course_users" {
  name = "course-assistant-users"
}

resource "verify_oidc_application" "exchange" {
  name                = "course-assistant-exchange"
  grant_types         = ["token_exchange", "ciba"]
  access_token_format = "jwt"

  access_policy = {
    id          = "1" # built in: Allow access from all devices
    grant_types = ["token_exchange"]
  }

  client_groups = {
    token_exchange = ["course-assistant"]
    introspect     = ["course-assistant"]
  }

  token_exchange = {
    actor_token_required            = true
    skip_default_may_act_validation = true
    actor_criteria                  = "true"
  }

  authorization_details = {
    types = [{ type = "vault:path_access" }]
  }

  ciba = {
    user_auth_channels = ["push"]
  }
}

resource "verify_application_access" "exchange" {
  application_id = verify_oidc_application.exchange.id
  users          = [verify_user.claire.id]
  groups         = [verify_group.course_users.id]
}
```

To use a policy by name instead of ID, look it up with `data "verify_access_policy" "hitl" { name = "..." }` and set `id = data.verify_access_policy.hitl.id`. The lookup needs the `readAccessPolicies` entitlement and has so far only been tested against the mock tenant.

A complete agent setup with both clients linked is in [`examples/agent`](examples/agent).

### Importing existing objects

To bring objects that already exist under Terraform's control, write a matching resource block and import it:

```sh
terraform import verify_user.claire claire                 # user name or ID
terraform import verify_group.readonly analyst-readonly     # group name or ID
terraform import verify_agent.assistant course-assistant    # agent name or ID
terraform import verify_oidc_application.console <application-id>
terraform import verify_application_access.console <application-id>
terraform import verify_agent_application_link.runtime <application-id>/<agent-id>
```

Optional application blocks that aren't in your configuration stay unmanaged after an import.

## Development

See [DEVELOPING.md](DEVELOPING.md) for setting the project up locally, how the code is organised, testing against the mock and a real tenant, and a step-by-step guide to adding functionality.

```sh
make test      # all tests against an in-process mock of Verify (no tenant needed)
make testacc   # provider tests against the tenant in .env
make install   # build and install the provider for local Terraform use
```
