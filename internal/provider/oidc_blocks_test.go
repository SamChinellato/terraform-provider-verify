package provider

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

// agenticConfig is an on-behalf-of token exchange client using every
// optional block, with access limited to a group and a user.
func agenticConfig(provider, name string, step int) string {
	actorRequired, authTypes, channels, groups := "true", `[{ type = "vault:path_access" }]`, `["push"]`, "[verify_group.g.id]"
	if step == 2 {
		actorRequired = "false"
		authTypes = `[{ type = "vault:path_access" }, { type = "urn:example:agent:banking", filter_option = "none" }]`
		channels = `["push", "email"]`
		groups = "[]"
	}
	return provider + fmt.Sprintf(`
resource "verify_user" "u" {
  user_name   = "%[1]s-user"
  given_name  = "Block"
  family_name = "Test"
  email       = "%[1]s@example.com"
  notify_type = "NONE"
}

resource "verify_group" "g" {
  name = "%[1]s-group"
}

resource "verify_oidc_application" "exchange" {
  name                = "%[1]s-exchange"
  grant_types         = ["token_exchange", "ciba"]
  access_token_format = "jwt"

  access_policy = {
    id          = "1" # built in: Allow access from all devices
    grant_types = ["token_exchange"]
  }

  client_groups = {
    token_exchange = ["%[1]s"]
    introspect     = ["%[1]s"]
  }

  token_exchange = {
    actor_token_required            = %[2]s
    skip_default_may_act_validation = true
    actor_criteria                  = "true"
  }

  authorization_details = {
    types = %[3]s
  }

  ciba = {
    user_auth_channels = %[4]s
  }
}

resource "verify_application_access" "exchange" {
  application_id = verify_oidc_application.exchange.id
  users          = [verify_user.u.id]
  groups         = %[5]s
}
`, name, actorRequired, authTypes, channels, groups)
}

func TestAgenticApplicationScenario(t *testing.T) {
	env := target(t)
	env.requireAPI(t, "/v2.0/Users?count=1", "Users and groups")
	name := randName("blocks")
	path := func(p ...string) tfjsonpath.Path {
		out := tfjsonpath.New(p[0])
		for _, k := range p[1:] {
			out = out.AtMapKey(k)
		}
		return out
	}

	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				Config: agenticConfig(env.Provider, name, 1),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("verify_oidc_application.exchange", path("access_policy", "id"), knownvalue.StringExact("1")),
					statecheck.ExpectKnownValue("verify_oidc_application.exchange", path("access_policy", "grant_types"),
						knownvalue.SetExact([]knownvalue.Check{knownvalue.StringExact("token_exchange")})),
					statecheck.ExpectKnownValue("verify_oidc_application.exchange", path("token_exchange", "actor_token_required"), knownvalue.Bool(true)),
					statecheck.ExpectKnownValue("verify_oidc_application.exchange", path("token_exchange", "subject_token_types"),
						knownvalue.SetExact([]knownvalue.Check{knownvalue.StringExact(accessTokenType)})),
					statecheck.ExpectKnownValue("verify_oidc_application.exchange", path("authorization_details", "types"), knownvalue.ListSizeExact(1)),
					statecheck.ExpectKnownValue("verify_oidc_application.exchange", path("ciba", "delivery_mode"), knownvalue.StringExact("poll")),
					statecheck.ExpectKnownValue("verify_application_access.exchange", tfjsonpath.New("users"), knownvalue.SetSizeExact(1)),
					statecheck.ExpectKnownValue("verify_application_access.exchange", tfjsonpath.New("groups"), knownvalue.SetSizeExact(1)),
				},
			},
			{
				Config: agenticConfig(env.Provider, name, 2),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("verify_oidc_application.exchange", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("verify_application_access.exchange", plancheck.ResourceActionUpdate),
				}},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("verify_oidc_application.exchange", path("token_exchange", "actor_token_required"), knownvalue.Bool(false)),
					statecheck.ExpectKnownValue("verify_oidc_application.exchange", path("authorization_details", "types"), knownvalue.ListSizeExact(2)),
					statecheck.ExpectKnownValue("verify_oidc_application.exchange", path("ciba", "user_auth_channels"), knownvalue.SetSizeExact(2)),
					statecheck.ExpectKnownValue("verify_application_access.exchange", tfjsonpath.New("groups"), knownvalue.SetSizeExact(0)),
					statecheck.ExpectKnownValue("verify_application_access.exchange", tfjsonpath.New("users"), knownvalue.SetSizeExact(1)),
				},
			},
			{
				ResourceName:      "verify_application_access.exchange",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// --- mock-only ---

func TestBlocks_UnsetBlocksKeepConsoleSettings(t *testing.T) {
	env := mockTarget(t)
	policy := env.Mock.SeedPolicy("console-policy")
	config := func(description string) string {
		return env.Provider + fmt.Sprintf(`
resource "verify_oidc_application" "app" {
  name        = "tfacc-plain"
  description = %q
  grant_types = ["token_exchange", "ciba"]
}
`, description)
	}
	consoleSettings := func(a map[string]any) {
		a["authPolicy"] = map[string]any{"id": policy, "grantTypes": []any{map[string]any{"tokenExchange": true}}}
		_, props := appProps(a)
		ac := props["additionalConfig"].(map[string]any)
		ac["clientGroups"] = map[string]any{"tokenExchange": []any{"console"}, "introspect": []any{"console"}}
		ac["introspectAuthorization"] = "app"
		ac["actorTokenRequired"] = true
		ac["actorCriteria"] = map[string]any{"expr": "console"}
		ac["authDetailTypes"] = []any{map[string]any{"type": "console:type", "filterOption": "none"}}
		ac["backchannelSettings"] = map[string]any{"deliveryMode": "poll", "userAuthChannels": []any{"email"}, "supportUserCode": true, "proximityCheck": "disabled"}
	}
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: config("v1")},
			{
				PreConfig:        func() { env.Mock.EditApplication(env.Mock.ApplicationID("tfacc-plain"), consoleSettings) },
				Config:           config("v2"),
				ConfigPlanChecks: expectAction("verify_oidc_application.app", plancheck.ResourceActionUpdate),
				Check: check(func() error {
					want := env.Mock.Application(env.Mock.ApplicationID("tfacc-plain"))
					consoleSettings(want) // what the console set, unchanged
					got := env.Mock.Application(env.Mock.ApplicationID("tfacc-plain"))
					_, wp := appProps(want)
					_, gp := appProps(got)
					delete(got["authPolicy"].(map[string]any), "name")
					if fmt.Sprint(gp["additionalConfig"]) != fmt.Sprint(wp["additionalConfig"]) || fmt.Sprint(got["authPolicy"]) != fmt.Sprint(want["authPolicy"]) {
						return fmt.Errorf("console settings changed:\n got %v %v\nwant %v %v", got["authPolicy"], gp["additionalConfig"], want["authPolicy"], wp["additionalConfig"])
					}
					if got["description"] != "v2" {
						return fmt.Errorf("description not updated")
					}
					return nil
				}),
			},
		},
	})
}

func TestBlocks_ConsoleEditsToManagedBlocksAreReverted(t *testing.T) {
	env := mockTarget(t)
	name := "tfacc-blocks"
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: agenticConfig(env.Provider, name, 1)},
			{
				PreConfig: func() {
					env.Mock.EditApplication(env.Mock.ApplicationID(name+"-exchange"), func(a map[string]any) {
						_, props := appProps(a)
						ac := props["additionalConfig"].(map[string]any)
						ac["actorTokenRequired"] = false
						ac["authDetailTypes"] = []any{}
						delete(a, "authPolicy")
					})
				},
				Config:           agenticConfig(env.Provider, name, 1),
				ConfigPlanChecks: expectAction("verify_oidc_application.exchange", plancheck.ResourceActionUpdate),
				Check: check(func() error {
					a := env.Mock.Application(env.Mock.ApplicationID(name + "-exchange"))
					_, props := appProps(a)
					ac := props["additionalConfig"].(map[string]any)
					if ac["actorTokenRequired"] != true || len(ac["authDetailTypes"].([]any)) != 1 || a["authPolicy"] == nil {
						return fmt.Errorf("not reverted: %v / %v", ac, a["authPolicy"])
					}
					return nil
				}),
			},
		},
	})
}

func TestAccess_ConsoleAssignmentsAreReconciled(t *testing.T) {
	env := mockTarget(t)
	config := env.Provider + `
resource "verify_group" "allowed" {
  name = "tfacc-allowed"
}

resource "verify_oidc_application" "app" {
  name        = "tfacc-access"
  grant_types = ["authorization_code"]
}

resource "verify_application_access" "app" {
  application_id = verify_oidc_application.app.id
  groups         = [verify_group.allowed.id]
}
`
	var intruder string
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: config},
			{
				PreConfig: func() {
					intruder = env.Mock.SeedGroup("everyone-else")
					env.Mock.Assign(env.Mock.ApplicationID("tfacc-access"), "group", intruder)
				},
				Config:           config,
				ConfigPlanChecks: expectAction("verify_application_access.app", plancheck.ResourceActionUpdate),
				Check: check(func() error {
					list := env.Mock.Access(env.Mock.ApplicationID("tfacc-access"))["entitlements"].([]any)
					if len(list) != 1 {
						return fmt.Errorf("assignments = %v, want only the managed group", list)
					}
					return nil
				}),
			},
		},
	})
}

func TestAccess_DestroyRemovesAssignments(t *testing.T) {
	env := mockTarget(t)
	appID := env.Mock.SeedApplication("existing-app", "")
	gid := env.Mock.SeedGroup("existing-group")
	env.Run(t, resource.TestCase{
		CheckDestroy: func(*terraform.State) error {
			a := env.Mock.Access(appID)
			if n := len(a["entitlements"].([]any)); n != 0 || a["birthRightAccess"] != false {
				return fmt.Errorf("after destroy: %v", a)
			}
			return nil
		},
		Steps: []resource.TestStep{{
			Config: env.Provider + fmt.Sprintf(`
resource "verify_application_access" "a" {
  application_id = %q
  all_users      = true
  groups         = [%q]
}
`, appID, gid),
		}},
	})
}

func TestAccessPolicyDataSource(t *testing.T) {
	env := mockTarget(t)
	for i := 0; i < 120; i++ { // forces a second page
		env.Mock.SeedPolicy(fmt.Sprintf("filler-%03d", i))
	}
	id := env.Mock.SeedPolicy("Banking HITL")
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				Config: env.Provider + `
data "verify_access_policy" "p" {
  name = "Banking HITL"
}

resource "verify_oidc_application" "app" {
  name        = "tfacc-policy"
  grant_types = ["token_exchange"]
  access_policy = {
    id          = data.verify_access_policy.p.id
    grant_types = ["token_exchange"]
  }
}
`,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("data.verify_access_policy.p", tfjsonpath.New("id"), knownvalue.StringExact(id)),
					statecheck.ExpectKnownValue("verify_oidc_application.app", tfjsonpath.New("access_policy").AtMapKey("id"), knownvalue.StringExact(id)),
				},
			},
			{
				Config:      env.Provider + `data "verify_access_policy" "p" { name = "nope" }`,
				ExpectError: regexp.MustCompile(`access policy\s+nope\s+not\s+found`),
			},
		},
	})
}

func TestAccessPolicyDataSourceWithoutEntitlement(t *testing.T) {
	env := mockTarget(t)
	env.Mock.DenyPolicyRead = true
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{{
			Config:      env.Provider + `data "verify_access_policy" "p" { name = "x" }`,
			ExpectError: regexp.MustCompile(`403`),
		}},
	})
}

func TestBlocks_Validation(t *testing.T) {
	env := mockTarget(t)
	for name, block := range map[string]string{
		"introspect authorization": `introspect_authorization = "everyone"`,
		"policy grant":             `access_policy = { id = "1", grant_types = ["magic"] }`,
		"policy without id":        `access_policy = { grant_types = ["token_exchange"] }`,
		"detail type without type": `authorization_details = { types = [{ filter_option = "none" }] }`,
	} {
		t.Run(name, func(t *testing.T) {
			env.Run(t, resource.TestCase{
				Steps: []resource.TestStep{{
					Config: env.Provider + fmt.Sprintf(`
resource "verify_oidc_application" "x" {
  name        = "tfacc-x"
  grant_types = ["token_exchange"]
  %s
}`, block),
					ExpectError: regexp.MustCompile(`(?i)invalid attribute|incorrect attribute value|required`),
				}},
			})
		})
	}
}

func TestBlocks_UnknownPolicyIsReported(t *testing.T) {
	env := mockTarget(t)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{{
			Config: env.Provider + `
resource "verify_oidc_application" "x" {
  name          = "tfacc-x"
  grant_types   = ["token_exchange"]
  access_policy = { id = "999999" }
}`,
			ExpectError: regexp.MustCompile(`unknown access policy 999999`),
		}},
	})
}
