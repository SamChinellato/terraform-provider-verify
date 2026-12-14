package provider

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

// These tests run against both the mock and, with TF_ACC=1, the real tenant.

var nonEmpty = knownvalue.StringRegexp(regexp.MustCompile(`.+`))

func circuitBreakerConfig(provider, suffix string, step int) string {
	// Step 2 moves claire into analyst-actions and changes the console URL.
	actionsMembers := "[verify_user.dave.id]"
	consoleURL := "https://agent-test.apps.example.com/console/"
	if step == 2 {
		actionsMembers = "[verify_user.dave.id, verify_user.claire.id]"
		consoleURL = "https://agent-test2.apps.example.com/console/"
	}
	return provider + fmt.Sprintf(`
locals {
  suffix = %[1]q
  groups_claim = [{
    name              = "groups"
    source            = "groupIds"
    update_on_refresh = true
  }]
}

resource "verify_user" "claire" {
  user_name   = "tfacc-claire-${local.suffix}"
  given_name  = "Claire"
  family_name = "Analyst"
  email       = "claire-${local.suffix}@example.com"
  notify_type = "NONE"
}

resource "verify_user" "dave" {
  user_name   = "tfacc-dave-${local.suffix}"
  given_name  = "Dave"
  family_name = "Analyst"
  email       = "dave-${local.suffix}@example.com"
  notify_type = "NONE"
}

resource "verify_group" "readonly" {
  name    = "tfacc-analyst-readonly-${local.suffix}"
  members = [verify_user.claire.id]
}

resource "verify_group" "actions" {
  name    = "tfacc-analyst-actions-${local.suffix}"
  members = %[2]s
}

resource "verify_oidc_application" "console" {
  name                = "tfacc-console-${local.suffix}"
  application_url     = %[3]q
  grant_types         = ["authorization_code"]
  redirect_uris       = ["https://agent-test.apps.example.com/callback"]
  post_logout_redirect_uris = ["https://agent-test.apps.example.com/console/"]
  require_pkce        = true
  client_auth_method  = "client_secret_basic"
  access_token_format = "jwt"
  audiences           = ["https://tenant.example.com/oauth2/token"]
  id_token_claims     = local.groups_claim
  access_token_claims = local.groups_claim
}

resource "verify_application_access" "console" {
  application_id = verify_oidc_application.console.id
  all_users      = true
}

resource "verify_oidc_application" "executor" {
  name                           = "tfacc-executor-${local.suffix}"
  grant_types                    = ["token_exchange"]
  access_token_format            = "jwt"
  include_client_id_in_audiences = true
  id_token_claims                = local.groups_claim
  access_token_claims            = local.groups_claim
}

resource "verify_application_access" "executor" {
  application_id = verify_oidc_application.executor.id
  all_users      = true
}
`, suffix, actionsMembers, consoleURL)
}

// TestCircuitBreakerScenario runs the full runbook: create, update in place,
// import every resource type, destroy. The framework also checks that a plan
// after each apply is empty.
func TestCircuitBreakerScenario(t *testing.T) {
	env := target(t)
	env.requireAPI(t, "/v2.0/Users?count=1", "Users and groups")
	suffix := acctest.RandStringFromCharSet(6, acctest.CharSetAlphaNum)

	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				Config: circuitBreakerConfig(env.Provider, suffix, 1),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("verify_user.claire", tfjsonpath.New("id"), nonEmpty),
					statecheck.ExpectKnownValue("verify_group.actions", tfjsonpath.New("members"), knownvalue.SetSizeExact(1)),
					statecheck.ExpectKnownValue("verify_oidc_application.console", tfjsonpath.New("client_id"), nonEmpty),
					statecheck.ExpectKnownValue("verify_oidc_application.console", tfjsonpath.New("client_secret"), nonEmpty),
					statecheck.ExpectKnownValue("verify_oidc_application.console", tfjsonpath.New("template_id"), knownvalue.StringExact("998")),
					statecheck.ExpectKnownValue("verify_oidc_application.console", tfjsonpath.New("post_logout_redirect_uris"),
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("https://agent-test.apps.example.com/console/")})),
					statecheck.ExpectKnownValue("verify_oidc_application.console", tfjsonpath.New("grant_types"),
						knownvalue.SetExact([]knownvalue.Check{knownvalue.StringExact("authorization_code")})),
					statecheck.ExpectKnownValue("verify_oidc_application.console", tfjsonpath.New("id_token_claims").AtSliceIndex(0).AtMapKey("source"),
						knownvalue.StringExact("groupIds")),
					statecheck.ExpectKnownValue("verify_oidc_application.executor", tfjsonpath.New("audiences"), knownvalue.ListSizeExact(0)),
					statecheck.ExpectKnownValue("verify_oidc_application.executor", tfjsonpath.New("client_secret"), nonEmpty),
					statecheck.ExpectKnownValue("verify_application_access.console", tfjsonpath.New("all_users"), knownvalue.Bool(true)),
				},
			},
			{
				Config: circuitBreakerConfig(env.Provider, suffix, 2),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("verify_group.actions", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("verify_oidc_application.console", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("verify_oidc_application.executor", plancheck.ResourceActionNoop),
						plancheck.ExpectResourceAction("verify_user.claire", plancheck.ResourceActionNoop),
					},
				},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("verify_group.actions", tfjsonpath.New("members"), knownvalue.SetSizeExact(2)),
					statecheck.ExpectKnownValue("verify_oidc_application.console", tfjsonpath.New("application_url"),
						knownvalue.StringExact("https://agent-test2.apps.example.com/console/")),
					statecheck.ExpectKnownValue("verify_oidc_application.console", tfjsonpath.New("client_secret"), nonEmpty),
				},
			},
			{
				ResourceName:            "verify_user.claire",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"notify_type"}, // creation-only
			},
			{
				ResourceName:      "verify_group.actions",
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				ResourceName:            "verify_oidc_application.console",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"client_secret"}, // may be masked on reads
			},
			{
				ResourceName:      "verify_application_access.console",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// TestUserAndGroupImportByName checks import accepts names as well as IDs.
func TestUserAndGroupImportByName(t *testing.T) {
	env := target(t)
	env.requireAPI(t, "/v2.0/Users?count=1", "Users and groups")
	user, group := randName("user"), randName("group")
	config := env.Provider + fmt.Sprintf(`
resource "verify_user" "u" {
  user_name   = %q
  given_name  = "Import"
  family_name = "Test"
  email       = "import@example.com"
  notify_type = "NONE"
}

resource "verify_group" "g" {
  name    = %q
  members = [verify_user.u.id]
}
`, user, group)

	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: config},
			{
				ResourceName:            "verify_user.u",
				ImportState:             true,
				ImportStateId:           user,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"notify_type"},
			},
			{
				ResourceName:      "verify_group.g",
				ImportState:       true,
				ImportStateId:     group,
				ImportStateVerify: true,
			},
		},
	})
}

// TestPublicClientHasNoSecret checks public_client suppresses the secret.
func TestPublicClientHasNoSecret(t *testing.T) {
	env := target(t)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{{
			Config: env.Provider + fmt.Sprintf(`
resource "verify_oidc_application" "spa" {
  name            = %q
  application_url = "https://spa.example.com/"
  redirect_uris   = ["https://spa.example.com/callback"]
  grant_types     = ["authorization_code"]
  public_client   = true
}
`, randName("spa")),
			ConfigStateChecks: []statecheck.StateCheck{
				statecheck.ExpectKnownValue("verify_oidc_application.spa", tfjsonpath.New("client_id"), nonEmpty),
				statecheck.ExpectKnownValue("verify_oidc_application.spa", tfjsonpath.New("client_secret"), knownvalue.StringExact("")),
			},
		}},
	})
}
