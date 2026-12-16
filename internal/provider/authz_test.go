package provider

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
)

// RAR type, CEL attribute and access policy, wired the way the tf-automation gateway uses them:
// the policy asks for MFA when the attribute (a CEL test over authorization_details) is true.
const authzConfig = `
resource "verify_authorization_detail_type" "t" {
  type        = "urn:tfacc:agent:action"
  description = %q
  schema = jsonencode({
    type                 = "object"
    required             = ["type", "action", "environment", "target"]
    additionalProperties = false
    properties = {
      type        = { type = "string", const = "urn:tfacc:agent:action" }
      action      = { type = "string", pattern = "^[a-z][a-z0-9_]*$" }
      environment = { type = "string" }
      target      = { type = "string" }
      approval    = { type = "boolean" }
    }
  })
}

resource "verify_custom_attribute" "needs_approval" {
  name        = "tfacc_needs_approval"
  description = "true when any authorization_details entry carries approval=true"
  function    = <<-EOT
    statements:
        - context: >
            authz := requestContext.authorization_details != null ? requestContext.authorization_details : []
        - return: >
            context.authz.exists(ad, ad.type == "urn:tfacc:agent:action" && has(ad.approval) && ad.approval == true)
  EOT
}

resource "verify_access_policy" "p" {
  name        = "tfacc-exchange"
  description = "tfacc"
  rules = [
    { name = "approval", action = "ACTION_MFA_ALWAYS", authn_methods = ["anyFactor"], when_attributes_true = [verify_custom_attribute.needs_approval.id] },
    { name = "default allow", action = "ACTION_ALLOW" },
  ]
}
`

func TestAuthz_CreateUpdateAndShape(t *testing.T) {
	env := mockTarget(t)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				Config: env.Provider + fmt.Sprintf(authzConfig, "v1"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("verify_authorization_detail_type.t", "id", "dXJuOnRmYWNjOmFnZW50OmFjdGlvbg"),
					resource.TestCheckResourceAttr("verify_access_policy.p", "rules.#", "2"),
					resource.TestCheckResourceAttrPair("verify_access_policy.p", "rules.0.when_attributes_true.0", "verify_custom_attribute.needs_approval", "id"),
					check(func() error {
						// What Verify receives: a customAttributes condition IN ["true"], and MFA.
						doc := env.Mock.PolicyDoc(env.Mock.PolicyIDByName("tfacc-exchange"))
						b, _ := json.Marshal(doc["rules"])
						for _, want := range []string{`"type":"customAttributes"`, `"opCode":"IN"`, `"values":["true"]`, `"action":"ACTION_MFA_ALWAYS"`, `"authnMethods":["anyFactor"]`} {
							if !strings.Contains(string(b), want) {
								return fmt.Errorf("policy rules missing %s: %s", want, b)
							}
						}
						if !strings.Contains(fmt.Sprint(doc["meta"]), "urn:access:policy:5.0:schema") {
							return fmt.Errorf("policy meta missing v5 schema")
						}
						return nil
					}),
					check(func() error {
						rt := env.Mock.AuthDetailType("dXJuOnRmYWNjOmFnZW50OmFjdGlvbg")
						if rt["signatureStrategy"] != "full_hash" || rt["consentInlineText"] == "" {
							return fmt.Errorf("RAR type missing console defaults: %v", rt)
						}
						return nil
					}),
				),
			},
			{
				// Description change updates in place, never replaces.
				Config:           env.Provider + fmt.Sprintf(authzConfig, "v2"),
				ConfigPlanChecks: expectAction("verify_authorization_detail_type.t", plancheck.ResourceActionUpdate),
				Check:            resource.TestCheckResourceAttr("verify_authorization_detail_type.t", "description", "v2"),
			},
			{
				// Re-applying the same config is a no-op: schema formatting and CEL whitespace are not drift.
				Config:           env.Provider + fmt.Sprintf(authzConfig, "v2"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			{
				ResourceName:      "verify_authorization_detail_type.t",
				ImportState:       true,
				ImportStateId:     "urn:tfacc:agent:action",
				ImportStateVerify: true,
			},
			{
				ResourceName:      "verify_access_policy.p",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func TestAuthz_PolicyEditedInConsoleIsReverted(t *testing.T) {
	env := mockTarget(t)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: env.Provider + fmt.Sprintf(authzConfig, "v1")},
			{
				// Someone flips the approval rule to ALLOW in the console: the plan restores MFA.
				PreConfig: func() {
					env.Mock.EditPolicyDoc(env.Mock.PolicyIDByName("tfacc-exchange"), func(d map[string]any) {
						d["rules"].([]any)[0].(map[string]any)["result"].(map[string]any)["action"] = "ACTION_ALLOW"
					})
				},
				Config:           env.Provider + fmt.Sprintf(authzConfig, "v1"),
				ConfigPlanChecks: expectAction("verify_access_policy.p", plancheck.ResourceActionUpdate),
				Check:            resource.TestCheckResourceAttr("verify_access_policy.p", "rules.0.action", "ACTION_MFA_ALWAYS"),
			},
		},
	})
}

func TestAuthz_UnmanagedPolicyConditionIsAnError(t *testing.T) {
	env := mockTarget(t)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: env.Provider + fmt.Sprintf(authzConfig, "v1")},
			{
				// A condition type this resource doesn't model must not be silently dropped.
				PreConfig: func() {
					env.Mock.EditPolicyDoc(env.Mock.PolicyIDByName("tfacc-exchange"), func(d map[string]any) {
						r := d["rules"].([]any)[1].(map[string]any)
						r["conditions"] = []any{map[string]any{"type": "ipAddress", "values": []any{"10.0.0.0/8"}}}
					})
				},
				Config:      env.Provider + fmt.Sprintf(authzConfig, "v1"),
				ExpectError: regexp.MustCompile(`(?s)condition, which verify_access_policy\s+does not manage`),
			},
			{
				// Put it back so destroy can run.
				PreConfig: func() {
					env.Mock.EditPolicyDoc(env.Mock.PolicyIDByName("tfacc-exchange"), func(d map[string]any) {
						d["rules"].([]any)[1].(map[string]any)["conditions"] = []any{}
					})
				},
				Config: env.Provider + fmt.Sprintf(authzConfig, "v1"),
			},
		},
	})
}

func TestAuthz_RARTypeDeletedOutsideTerraformIsRecreated(t *testing.T) {
	env := mockTarget(t)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: env.Provider + fmt.Sprintf(authzConfig, "v1")},
			{
				PreConfig:        func() { env.Mock.DeleteAuthDetailType("dXJuOnRmYWNjOmFnZW50OmFjdGlvbg") },
				Config:           env.Provider + fmt.Sprintf(authzConfig, "v1"),
				ConfigPlanChecks: expectAction("verify_authorization_detail_type.t", plancheck.ResourceActionCreate),
			},
		},
	})
}

func TestAuthz_ValidationBeforeAnyCall(t *testing.T) {
	env := mockTarget(t)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				Config: env.Provider + `
resource "verify_authorization_detail_type" "bad" {
  type   = "not a urn"
  schema = "{not json"
}`,
				ExpectError: regexp.MustCompile(`(?s)must be a URN or https URI.*Invalid JSON|(?s)Invalid JSON.*must be a URN`),
			},
			{
				Config: env.Provider + `
resource "verify_access_policy" "bad" {
  name  = "tfacc-bad"
  rules = [{ name = "x", action = "ACTION_MAYBE" }]
}`,
				ExpectError: regexp.MustCompile(`value must be one of`),
			},
		},
	})
}

func TestAuthz_DefaultAuthnMethodsOnAllowAreNotDrift(t *testing.T) {
	// Verify stores ["anyFactor"] on an ALLOW rule sent with none. That must not fail the apply or
	// show as a change; an MFA rule's methods are still compared exactly.
	env := mockTarget(t)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				Config: env.Provider + fmt.Sprintf(authzConfig, "v1"),
				Check: check(func() error {
					doc := env.Mock.PolicyDoc(env.Mock.PolicyIDByName("tfacc-exchange"))
					res := doc["rules"].([]any)[1].(map[string]any)["result"].(map[string]any)
					if fmt.Sprint(res["authnMethods"]) != "[anyFactor]" {
						return fmt.Errorf("mock should store the default like Verify, got %v", res["authnMethods"])
					}
					return nil
				}),
			},
			{
				Config:           env.Provider + fmt.Sprintf(authzConfig, "v1"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			{
				// Someone changes the MFA rule's factor in the console: that IS drift.
				PreConfig: func() {
					env.Mock.EditPolicyDoc(env.Mock.PolicyIDByName("tfacc-exchange"), func(d map[string]any) {
						d["rules"].([]any)[0].(map[string]any)["result"].(map[string]any)["authnMethods"] = []any{"emailotp"}
					})
				},
				Config:           env.Provider + fmt.Sprintf(authzConfig, "v1"),
				ConfigPlanChecks: expectAction("verify_access_policy.p", plancheck.ResourceActionUpdate),
			},
		},
	})
}

func TestClaims_StaticMayActRoundTrips(t *testing.T) {
	// may_act as a fixed JSON value (function.custom), next to a normal attribute claim.
	env := mockTarget(t)
	cfg := func(sub string) string {
		return env.Provider + fmt.Sprintf(`
resource "verify_oidc_application" "signin" {
  name            = "tfacc-signin"
  application_url = "https://app.example.com/"
  redirect_uris   = ["https://app.example.com/callback"]
  grant_types     = ["authorization_code"]
  access_token_claims = [
    { name = "groups", source = "groupIds" },
    { name = "may_act", value = jsonencode({ sub = %q }) },
  ]
}`, sub)
	}
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				Config: cfg("agent-1"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("verify_oidc_application.signin", "access_token_claims.1.value", `{"sub":"agent-1"}`),
					check(func() error {
						app := env.Mock.Application(env.Mock.ApplicationID("tfacc-signin"))
						oidc, _ := appProps(app)
						maps := oidc["token"].(map[string]any)["attributeMappings"].([]any)
						b, _ := json.Marshal(maps)
						if !strings.Contains(string(b), `"targetName":"may_act"`) || !strings.Contains(string(b), `"custom":"{\"sub\":\"agent-1\"}"`) {
							return fmt.Errorf("may_act not sent as function.custom: %s", b)
						}
						if !strings.Contains(string(b), `"targetName":"groups"`) || !strings.Contains(string(b), `"sourceId"`) {
							return fmt.Errorf("attribute claim lost: %s", b)
						}
						return nil
					}),
				),
			},
			{
				Config:           cfg("agent-1"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			{
				Config:           cfg("agent-2"),
				ConfigPlanChecks: expectAction("verify_oidc_application.signin", plancheck.ResourceActionUpdate),
				Check:            resource.TestCheckResourceAttr("verify_oidc_application.signin", "access_token_claims.1.value", `{"sub":"agent-2"}`),
			},
			{
				Config: env.Provider + `
resource "verify_oidc_application" "signin" {
  name            = "tfacc-signin"
  application_url = "https://app.example.com/"
  redirect_uris   = ["https://app.example.com/callback"]
  grant_types     = ["authorization_code"]
  access_token_claims = [{ name = "may_act", source = "groupIds", value = "{}" }]
}`,
				ExpectError: regexp.MustCompile(`needs exactly one of source or value`),
			},
		},
	})
}
