package provider

import (
	"fmt"
	"net/http"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

// These tests need to change the mock behind the provider's back (drift),
// inject failures or inspect requests, so they only run against the mock.

const userConfig = `
resource "verify_user" "u" {
  user_name   = "tfacc-drift"
  given_name  = "Drift"
  family_name = "Test"
  email       = "drift@example.com"
  notify_type = "NONE"
}
`

const appConfig = `
resource "verify_oidc_application" "app" {
  name            = "tfacc-app"
  description     = %q
  application_url = "https://app.example.com/"
  redirect_uris   = ["https://app.example.com/callback"]
  grant_types     = ["authorization_code"]
  id_token_claims = [{ name = "groups", source = "groupIds", update_on_refresh = true }]
}

resource "verify_application_access" "app" {
  application_id = verify_oidc_application.app.id
  all_users      = true
}
`

func expectAction(addr string, action plancheck.ResourceActionType) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(addr, action)}}
}

func check(f func() error) resource.TestCheckFunc {
	return func(*terraform.State) error { return f() }
}

func appProps(app map[string]any) (oidc, props map[string]any) {
	oidc = app["providers"].(map[string]any)["oidc"].(map[string]any)
	return oidc, oidc["properties"].(map[string]any)
}

func TestDrift_UserDeletedOutsideTerraformIsRecreated(t *testing.T) {
	env := mockTarget(t)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: env.Provider + userConfig},
			{
				PreConfig:        func() { env.Mock.DeleteUser(env.Mock.UserID("tfacc-drift")) },
				Config:           env.Provider + userConfig,
				ConfigPlanChecks: expectAction("verify_user.u", plancheck.ResourceActionCreate),
			},
		},
	})
}

func TestDrift_UserEditedInConsoleIsReverted(t *testing.T) {
	env := mockTarget(t)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: env.Provider + userConfig},
			{
				PreConfig: func() {
					env.Mock.EditUser(env.Mock.UserID("tfacc-drift"), func(u map[string]any) {
						u["name"].(map[string]any)["givenName"] = "Changed"
						u["title"] = "set in console"
					})
				},
				Config:           env.Provider + userConfig,
				ConfigPlanChecks: expectAction("verify_user.u", plancheck.ResourceActionUpdate),
				Check: check(func() error {
					u := env.Mock.User(env.Mock.UserID("tfacc-drift"))
					if u["name"].(map[string]any)["givenName"] != "Drift" {
						return fmt.Errorf("given name not reverted: %v", u["name"])
					}
					if u["title"] != "set in console" {
						return fmt.Errorf("unmanaged title was lost")
					}
					return nil
				}),
			},
		},
	})
}

func TestDrift_GroupMemberAddedInConsoleIsRemoved(t *testing.T) {
	env := mockTarget(t)
	config := env.Provider + userConfig + `
resource "verify_group" "g" {
  name    = "tfacc-group"
  members = [verify_user.u.id]
}
`
	var intruder string
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: config},
			{
				PreConfig: func() {
					intruder = env.Mock.SeedUser("intruder", "In", "Truder", "i@example.com")
					env.Mock.EditGroup(env.Mock.GroupID("tfacc-group"), func(g map[string]any) {
						g["members"] = append(g["members"].([]any), map[string]any{"type": "user", "value": intruder})
					})
				},
				Config:           config,
				ConfigPlanChecks: expectAction("verify_group.g", plancheck.ResourceActionUpdate),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("verify_group.g", tfjsonpath.New("members"), knownvalue.SetSizeExact(1)),
				},
				Check: check(func() error {
					if n := len(env.Mock.Group(env.Mock.GroupID("tfacc-group"))["members"].([]any)); n != 1 {
						return fmt.Errorf("group has %d members, want 1", n)
					}
					return nil
				}),
			},
		},
	})
}

func TestDrift_ApplicationEditedInConsoleIsReverted(t *testing.T) {
	env := mockTarget(t)
	config := env.Provider + fmt.Sprintf(appConfig, "")
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: config},
			{
				PreConfig: func() {
					env.Mock.EditApplication(env.Mock.ApplicationID("tfacc-app"), func(a map[string]any) {
						oidc, props := appProps(a)
						oidc["requirePkceVerification"] = "false"
						props["grantTypes"].(map[string]any)["implicit"] = "true"
						a["attributeMappings"] = []any{}
					})
				},
				Config:           config,
				ConfigPlanChecks: expectAction("verify_oidc_application.app", plancheck.ResourceActionUpdate),
				Check: check(func() error {
					a := env.Mock.Application(env.Mock.ApplicationID("tfacc-app"))
					oidc, props := appProps(a)
					if oidc["requirePkceVerification"] != "true" || props["grantTypes"].(map[string]any)["implicit"] != "false" {
						return fmt.Errorf("console edits not reverted: pkce=%v implicit=%v", oidc["requirePkceVerification"], props["grantTypes"])
					}
					if len(a["attributeMappings"].([]any)) != 1 {
						return fmt.Errorf("claim not restored: %v", a["attributeMappings"])
					}
					return nil
				}),
			},
		},
	})
}

func TestDrift_UnmanagedApplicationSettingsSurviveUpdates(t *testing.T) {
	env := mockTarget(t)
	var clientID string
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				Config: env.Provider + fmt.Sprintf(appConfig, "v1"),
				Check: check(func() error {
					_, props := appProps(env.Mock.Application(env.Mock.ApplicationID("tfacc-app")))
					clientID = props["clientId"].(string)
					return nil
				}),
			},
			{
				// Settings the provider doesn't model, changed in the console.
				PreConfig: func() {
					env.Mock.EditApplication(env.Mock.ApplicationID("tfacc-app"), func(a map[string]any) {
						_, props := appProps(a)
						props["additionalConfig"].(map[string]any)["dpopBoundAccessTokens"] = true
						a["customization"] = map[string]any{"themeId": "custom-theme"}
					})
				},
				Config:           env.Provider + fmt.Sprintf(appConfig, "v2"),
				ConfigPlanChecks: expectAction("verify_oidc_application.app", plancheck.ResourceActionUpdate),
				Check: check(func() error {
					a := env.Mock.Application(env.Mock.ApplicationID("tfacc-app"))
					_, props := appProps(a)
					if a["description"] != "v2" {
						return fmt.Errorf("description = %v", a["description"])
					}
					if props["additionalConfig"].(map[string]any)["dpopBoundAccessTokens"] != true {
						return fmt.Errorf("dpopBoundAccessTokens was reset")
					}
					if a["customization"].(map[string]any)["themeId"] != "custom-theme" {
						return fmt.Errorf("theme was reset")
					}
					if props["clientId"] != clientID {
						return fmt.Errorf("client ID changed on update")
					}
					return nil
				}),
			},
		},
	})
}

func TestDrift_ApplicationDeletedOutsideTerraformIsRecreated(t *testing.T) {
	env := mockTarget(t)
	config := env.Provider + fmt.Sprintf(appConfig, "")
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: config},
			{
				PreConfig: func() { env.Mock.DeleteApplication(env.Mock.ApplicationID("tfacc-app")) },
				Config:    config,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("verify_oidc_application.app", plancheck.ResourceActionCreate),
					plancheck.ExpectResourceAction("verify_application_access.app", plancheck.ResourceActionCreate),
				}},
			},
		},
	})
}

func TestDrift_AccessTurnedOffInConsoleIsRestored(t *testing.T) {
	env := mockTarget(t)
	config := env.Provider + fmt.Sprintf(appConfig, "")
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: config},
			{
				PreConfig: func() {
					env.Mock.SetAccess(env.Mock.ApplicationID("tfacc-app"), false, false)
				},
				Config:           config,
				ConfigPlanChecks: expectAction("verify_application_access.app", plancheck.ResourceActionUpdate),
				Check: check(func() error {
					if env.Mock.Access(env.Mock.ApplicationID("tfacc-app"))["birthRightAccess"] != true {
						return fmt.Errorf("access not restored")
					}
					return nil
				}),
			},
		},
	})
}

func TestFailure_APIErrorIsShown(t *testing.T) {
	env := mockTarget(t)
	env.Mock.FailNext(http.MethodPost, "/v1.0/applications", http.StatusBadRequest, 1,
		`{"messageId":"CSIAQ0999","messageDescription":"Something specific went wrong."}`)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{{
			Config:      env.Provider + fmt.Sprintf(appConfig, ""),
			ExpectError: regexp.MustCompile(`(?s)Error creating OIDC application.*Something\s+specific\s+went\s+wrong`),
		}},
	})
}

func TestFailure_DuplicateUserName(t *testing.T) {
	env := mockTarget(t)
	env.Mock.SeedUser("tfacc-drift", "Already", "Here", "x@example.com")
	env.Run(t, resource.TestCase{
		CheckDestroy: func(*terraform.State) error { return nil },
		Steps: []resource.TestStep{{
			Config:      env.Provider + userConfig,
			ExpectError: regexp.MustCompile(`returned 409`),
		}},
	})
}

func TestFailure_ReadAfterCreateFailsWithoutOrphaning(t *testing.T) {
	env := mockTarget(t)
	// The app is created, then the follow-up read fails. The ID must still
	// reach state so destroy can delete it (checked by CheckDestroy).
	env.Mock.FailNext(http.MethodGet, "/v1.0/applications/", http.StatusInternalServerError, 1, "boom")
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{{
			Config:      env.Provider + fmt.Sprintf(appConfig, ""),
			ExpectError: regexp.MustCompile(`Error reading OIDC application after create`),
		}},
	})
}

func TestFailure_TransientErrorsAreRetried(t *testing.T) {
	env := mockTarget(t)
	env.Mock.FailNextWithHeaders(http.MethodPost, "/v2.0/Users", http.StatusTooManyRequests, 1, "", map[string]string{"Retry-After": "1"})
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{{Config: env.Provider + userConfig}},
	})
}

func TestValidation_RejectedBeforeAnyAPICall(t *testing.T) {
	env := mockTarget(t)
	cases := map[string]string{
		"grant type": `
resource "verify_oidc_application" "x" {
  name        = "tfacc-x"
  grant_types = ["magic"]
}`,
		"no grant types": `
resource "verify_oidc_application" "x" {
  name        = "tfacc-x"
  grant_types = []
}`,
		"token format": `
resource "verify_oidc_application" "x" {
  name                = "tfacc-x"
  grant_types         = ["authorization_code"]
  access_token_format = "paseto"
}`,
		"consent": `
resource "verify_oidc_application" "x" {
  name           = "tfacc-x"
  grant_types    = ["authorization_code"]
  consent_action = "sometimes"
}`,
		"notify type": `
resource "verify_user" "x" {
  user_name   = "tfacc-x"
  given_name  = "X"
  family_name = "Y"
  email       = "x@example.com"
  notify_type = "SMS"
}`,
	}
	for name, config := range cases {
		t.Run(name, func(t *testing.T) {
			env.Run(t, resource.TestCase{
				Steps: []resource.TestStep{{
					Config:      env.Provider + config,
					ExpectError: regexp.MustCompile(`(?i)invalid attribute|must contain at least`),
				}},
			})
		})
	}
	for _, r := range env.Mock.Requests() {
		if r.Method != http.MethodGet {
			t.Errorf("validation failure still sent %s %s", r.Method, r.Path)
		}
	}
}

func TestUnknownClaimSourceIsAnError(t *testing.T) {
	env := mockTarget(t)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{{
			Config: env.Provider + `
resource "verify_oidc_application" "x" {
  name            = "tfacc-x"
  grant_types     = ["authorization_code"]
  id_token_claims = [{ name = "groups", source = "noSuchAttribute" }]
}`,
			ExpectError: regexp.MustCompile(`no Verify attribute named noSuchAttribute`),
		}},
	})
}

func TestProviderConfigMissing(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	_ = mockTarget(t) // skip under TF_ACC
	for _, v := range []string{"VERIFY_TENANT", "VERIFY_CLIENT_ID", "VERIFY_CLIENT_SECRET"} {
		t.Setenv(v, "")
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: protoV6Factories,
		Steps: []resource.TestStep{{
			Config:      `provider "verify" {}` + userConfig,
			ExpectError: regexp.MustCompile(`Missing provider configuration`),
		}},
	})
}

func TestProviderConfigFromEnvironment(t *testing.T) {
	env := mockTarget(t)
	t.Setenv("VERIFY_TENANT", env.Mock.URL())
	t.Setenv("VERIFY_CLIENT_ID", "test-client")
	t.Setenv("VERIFY_CLIENT_SECRET", "test-secret")
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{{Config: `provider "verify" {}` + userConfig}},
	})
}

func TestBadCredentialsAreReported(t *testing.T) {
	env := mockTarget(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: protoV6Factories,
		Steps: []resource.TestStep{{
			Config: fmt.Sprintf(`
provider "verify" {
  tenant        = %q
  client_id     = "test-client"
  client_secret = "wrong"
}
`, env.Mock.URL()) + userConfig,
			ExpectError: regexp.MustCompile(`invalid_client`),
		}},
	})
}

func TestDataSources(t *testing.T) {
	env := mockTarget(t)
	uid := env.Mock.SeedUser("existing", "Exi", "Sting", "e@example.com")
	gid := env.Mock.SeedGroup("existing-group", uid)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				Config: env.Provider + `
data "verify_user" "u" {
  user_name = "existing"
}

data "verify_group" "g" {
  name = "existing-group"
}
`,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("data.verify_user.u", tfjsonpath.New("id"), knownvalue.StringExact(uid)),
					statecheck.ExpectKnownValue("data.verify_user.u", tfjsonpath.New("email"), knownvalue.StringExact("e@example.com")),
					statecheck.ExpectKnownValue("data.verify_group.g", tfjsonpath.New("id"), knownvalue.StringExact(gid)),
					statecheck.ExpectKnownValue("data.verify_group.g", tfjsonpath.New("members"),
						knownvalue.SetExact([]knownvalue.Check{knownvalue.StringExact(uid)})),
				},
			},
			{
				Config:      env.Provider + `data "verify_user" "missing" { user_name = "nobody" }`,
				ExpectError: regexp.MustCompile(`user nobody not found`),
			},
		},
	})
}

// Verify returns redirect URIs sorted. A config listing them in another order must apply cleanly and
// then plan no changes (it failed with "inconsistent result after apply" before keepOrder).
func TestRedirectURIOrderFromVerifyIsNotDrift(t *testing.T) {
	env := mockTarget(t)
	config := env.Provider + `
resource "verify_oidc_application" "app" {
  name            = "tfacc-order"
  application_url = "https://app.example.com/"
  redirect_uris   = ["https://localhost:3000/auth/callback", "http://localhost:3000/auth/callback"]
  grant_types     = ["authorization_code"]
}
`
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: config},
			{Config: config, ConfigPlanChecks: expectAction("verify_oidc_application.app", plancheck.ResourceActionNoop)},
		},
	})
}
