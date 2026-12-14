# An AI agent with its runtime identity client and a token exchange client,
# the setup used for on-behalf-of (OBO) flows.
#
#   set -a; source ../../.env; set +a
#   terraform init && terraform apply

terraform {
  required_version = ">= 1.5"
  required_providers {
    verify = {
      source = "samchinellato/verify"
    }
  }
}

# Reads VERIFY_TENANT, VERIFY_CLIENT_ID and VERIFY_CLIENT_SECRET. The API
# client needs writeAgents, manageAgentStatus (to set status), Manage
# application lifecycle, and Manage users and groups.
provider "verify" {}

resource "verify_agent" "course_assistant" {
  display_name = "course-assistant"
  description  = "Answers course questions and calls course tools for the signed-in user"
  tags         = ["courses", "mcp"]

  # Omit status to leave approval to an administrator in the console.
  status = "ACTIVE"
}

# The client the agent authenticates as. Its tokens carry the agent ID as
# the subject.
resource "verify_oidc_application" "runtime" {
  name        = "course-assistant-runtime"
  grant_types = ["client_credentials"]
}

resource "verify_agent_application_link" "runtime" {
  agent_id       = verify_agent.course_assistant.id
  application_id = verify_oidc_application.runtime.id
  purposes       = ["agent_id"]
}

# The client that exchanges a user's token for one the agent can use on
# their behalf.
resource "verify_oidc_application" "exchange" {
  name                           = "course-assistant-exchange"
  grant_types                    = ["token_exchange", "ciba"]
  access_token_format            = "jwt"
  include_client_id_in_audiences = true
  access_token_claims            = [{ name = "groups", source = "groupIds", update_on_refresh = true }]

  # The agent must present its own token as the actor.
  token_exchange = {
    actor_token_required = true
  }

  # Only these clients may exchange or introspect each other's tokens.
  client_groups = {
    token_exchange = ["course-assistant"]
    introspect     = ["course-assistant"]
  }

  # What the agent may ask to do on the user's behalf.
  authorization_details = {
    types = [{ type = "vault:path_access" }]
  }

  # Ask the user to approve on their phone.
  ciba = {
    user_auth_channels = ["push"]
  }

  # Apply an access policy, e.g. a human-in-the-loop policy, to exchanges.
  # access_policy = {
  #   id          = data.verify_access_policy.hitl.id
  #   grant_types = ["token_exchange"]
  # }
}

# Only members of this group may use the exchange client.
resource "verify_group" "course_users" {
  name = "course-assistant-users"
}

resource "verify_application_access" "exchange" {
  application_id = verify_oidc_application.exchange.id
  groups         = [verify_group.course_users.id]
}

resource "verify_agent_application_link" "exchange" {
  agent_id       = verify_agent.course_assistant.id
  application_id = verify_oidc_application.exchange.id
}

output "agent_id" {
  value = verify_agent.course_assistant.id
}

output "runtime_client_id" {
  value = verify_oidc_application.runtime.client_id
}

output "runtime_client_secret" {
  value     = verify_oidc_application.runtime.client_secret
  sensitive = true
}
