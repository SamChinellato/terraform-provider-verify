package provider

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/compare"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

// agentConfig is an agent with the two applications an on-behalf-of agent
// needs: a runtime client it authenticates as (purpose agent_id), and a
// linked token exchange client.
func agentConfig(provider, name string, step int) string {
	description, tags, exchangeLink := "first", `["tfacc", "one"]`, true
	switch step {
	case 2:
		description, tags = "second", `["tfacc", "two"]`
	case 3:
		// Unlink the exchange client and drop the agent's description.
		description, exchangeLink = "", false
	}
	config := provider + fmt.Sprintf(`
resource "verify_agent" "a" {
  display_name = %[1]q
  description  = %[2]q
  status       = "ACTIVE"
  tags         = %[3]s
}

resource "verify_oidc_application" "runtime" {
  name        = "%[1]s-runtime"
  grant_types = ["client_credentials"]
}

resource "verify_agent_application_link" "runtime" {
  agent_id       = verify_agent.a.id
  application_id = verify_oidc_application.runtime.id
  purposes       = ["agent_id"]
}

resource "verify_oidc_application" "exchange" {
  name                = "%[1]s-exchange"
  grant_types         = ["token_exchange"]
  access_token_format = "jwt"
}
`, name, description, tags)
	if exchangeLink {
		config += `
resource "verify_agent_application_link" "exchange" {
  agent_id       = verify_agent.a.id
  application_id = verify_oidc_application.exchange.id
}
`
	}
	return config
}

func TestAgentScenario(t *testing.T) {
	env := target(t)
	env.requireAPI(t, "/v1.0/Agents?count=1", "AI agents")
	name := randName("agent")

	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				Config: agentConfig(env.Provider, name, 1),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("verify_agent.a", tfjsonpath.New("id"), nonEmpty),
					statecheck.ExpectKnownValue("verify_agent.a", tfjsonpath.New("status"), knownvalue.StringExact("ACTIVE")),
					statecheck.ExpectKnownValue("verify_agent.a", tfjsonpath.New("created_by"), nonEmpty),
					statecheck.ExpectKnownValue("verify_agent_application_link.runtime", tfjsonpath.New("purposes"),
						knownvalue.SetExact([]knownvalue.Check{knownvalue.StringExact("agent_id")})),
					statecheck.CompareValuePairs("verify_agent_application_link.runtime", tfjsonpath.New("agent_id"),
						"verify_agent.a", tfjsonpath.New("id"), compare.ValuesSame()),
				},
			},
			{
				// The refresh before this step sees both links on the agent.
				Config: agentConfig(env.Provider, name, 2),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("verify_agent.a", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("verify_oidc_application.runtime", plancheck.ResourceActionNoop),
					plancheck.ExpectResourceAction("verify_agent_application_link.runtime", plancheck.ResourceActionNoop),
				}},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("verify_agent.a", tfjsonpath.New("description"), knownvalue.StringExact("second")),
					statecheck.ExpectKnownValue("verify_agent.a", tfjsonpath.New("oauth_clients"), knownvalue.ListSizeExact(2)),
					statecheck.ExpectKnownValue("verify_agent.a", tfjsonpath.New("status"), knownvalue.StringExact("ACTIVE")),
				},
			},
			{
				Config: agentConfig(env.Provider, name, 3),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("verify_agent.a", tfjsonpath.New("description"), knownvalue.StringExact("")),
					statecheck.ExpectKnownValue("verify_agent.a", tfjsonpath.New("oauth_clients"), knownvalue.ListSizeExact(1)),
				},
			},
			{
				ResourceName:      "verify_agent.a",
				ImportState:       true,
				ImportStateId:     name, // by display name
				ImportStateVerify: true,
				// Links refresh from the applications; compared above.
				ImportStateVerifyIgnore: []string{"oauth_clients"},
			},
			{
				ResourceName:            "verify_oidc_application.runtime",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"client_secret"},
			},
			{
				ResourceName:      "verify_agent_application_link.runtime",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// TestAgentDeletedWithItsLinkInOneApply removes an agent and its link
// together while keeping the application. The link must go first, since
// Verify refuses to delete a linked agent.
func TestAgentDeletedWithItsLinkInOneApply(t *testing.T) {
	env := target(t)
	env.requireAPI(t, "/v1.0/Agents?count=1", "AI agents")
	name := randName("agent")
	app := fmt.Sprintf(`
resource "verify_oidc_application" "runtime" {
  name        = "%s-runtime"
  grant_types = ["client_credentials"]
}
`, name)

	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				Config: env.Provider + app + fmt.Sprintf(`
resource "verify_agent" "a" {
  display_name = %q
}

resource "verify_agent_application_link" "l" {
  agent_id       = verify_agent.a.id
  application_id = verify_oidc_application.runtime.id
  purposes       = ["agent_id"]
}
`, name),
			},
			{
				Config: env.Provider + app,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("verify_agent.a", plancheck.ResourceActionDestroy),
					plancheck.ExpectResourceAction("verify_agent_application_link.l", plancheck.ResourceActionDestroy),
					plancheck.ExpectResourceAction("verify_oidc_application.runtime", plancheck.ResourceActionNoop),
				}},
			},
		},
	})
}

// --- mock-only: drift, review workflow, failures ---

func TestAgent_UnsetStatusIsLeftToTheConsole(t *testing.T) {
	env := mockTarget(t)
	config := env.Provider + `
resource "verify_agent" "a" {
  display_name = "tfacc-review"
}
`
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				Config: config,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("verify_agent.a", tfjsonpath.New("status"), knownvalue.StringExact("UNDER_REVIEW")),
				},
			},
			{
				// An administrator approves the agent; Terraform must not undo it.
				PreConfig: func() {
					env.Mock.EditAgent(env.Mock.AgentID("tfacc-review"), func(a map[string]any) { a["status"] = "ACTIVE" })
				},
				Config:           config,
				ConfigPlanChecks: expectAction("verify_agent.a", plancheck.ResourceActionNoop),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("verify_agent.a", tfjsonpath.New("status"), knownvalue.StringExact("ACTIVE")),
				},
			},
			{
				// Other changes still leave status alone.
				Config: env.Provider + `
resource "verify_agent" "a" {
  display_name = "tfacc-review"
  description  = "now with a description"
}
`,
				Check: check(func() error {
					if s := env.Mock.Agent(env.Mock.AgentID("tfacc-review"))["status"]; s != "ACTIVE" {
						return fmt.Errorf("status = %v, want ACTIVE", s)
					}
					return nil
				}),
			},
		},
	})
}

func TestAgent_SetStatusIsEnforced(t *testing.T) {
	env := mockTarget(t)
	config := env.Provider + `
resource "verify_agent" "a" {
  display_name = "tfacc-enforced"
  status       = "ACTIVE"
}
`
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: config},
			{
				PreConfig: func() {
					env.Mock.EditAgent(env.Mock.AgentID("tfacc-enforced"), func(a map[string]any) { a["status"] = "SUSPENDED" })
				},
				Config:           config,
				ConfigPlanChecks: expectAction("verify_agent.a", plancheck.ResourceActionUpdate),
				Check: check(func() error {
					if s := env.Mock.Agent(env.Mock.AgentID("tfacc-enforced"))["status"]; s != "ACTIVE" {
						return fmt.Errorf("status = %v, want ACTIVE", s)
					}
					return nil
				}),
			},
		},
	})
}

func TestAgent_ConsoleEditsAreReverted(t *testing.T) {
	env := mockTarget(t)
	config := env.Provider + `
resource "verify_agent" "a" {
  display_name = "tfacc-edited"
  description  = "managed"
  tags         = ["managed"]
}
`
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: config},
			{
				PreConfig: func() {
					env.Mock.EditAgent(env.Mock.AgentID("tfacc-edited"), func(a map[string]any) {
						a["description"] = "changed in console"
						a["tags"] = []any{"managed", "extra"}
					})
				},
				Config:           config,
				ConfigPlanChecks: expectAction("verify_agent.a", plancheck.ResourceActionUpdate),
				Check: check(func() error {
					a := env.Mock.Agent(env.Mock.AgentID("tfacc-edited"))
					if a["description"] != "managed" || fmt.Sprint(a["tags"]) != "[managed]" {
						return fmt.Errorf("not reverted: %v", a)
					}
					return nil
				}),
			},
		},
	})
}

func TestAgent_DeletedOutsideTerraformIsRecreated(t *testing.T) {
	env := mockTarget(t)
	config := env.Provider + `
resource "verify_agent" "a" {
  display_name = "tfacc-gone"
}
`
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: config},
			{
				PreConfig:        func() { env.Mock.DeleteAgent(env.Mock.AgentID("tfacc-gone")) },
				Config:           config,
				ConfigPlanChecks: expectAction("verify_agent.a", plancheck.ResourceActionCreate),
			},
		},
	})
}

func TestAgent_LinkRemovedInConsoleIsRestored(t *testing.T) {
	env := mockTarget(t)
	name := "tfacc-relink"
	config := agentConfig(env.Provider, name, 1)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: config},
			{
				PreConfig: func() {
					env.Mock.EditApplication(env.Mock.ApplicationID(name+"-runtime"), func(a map[string]any) {
						_, props := appProps(a)
						delete(props, "entityType")
						delete(props, "entityId")
						a["tags"] = []any{"added-in-console"}
					})
				},
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("verify_agent_application_link.runtime", plancheck.ResourceActionCreate),
					plancheck.ExpectResourceAction("verify_oidc_application.runtime", plancheck.ResourceActionNoop),
				}},
				Check: check(func() error {
					a := env.Mock.Application(env.Mock.ApplicationID(name + "-runtime"))
					_, props := appProps(a)
					if props["entityId"] != env.Mock.AgentID(name) || props["entityType"] != "agent" {
						return fmt.Errorf("link not restored: %v", props)
					}
					// Our purpose tag is back; the console's own tag is kept.
					if fmt.Sprint(a["tags"]) != "[added-in-console purpose=agent_id]" {
						return fmt.Errorf("tags = %v", a["tags"])
					}
					return nil
				}),
			},
		},
	})
}

func TestAgent_ExistingAgentsAreNeverTouched(t *testing.T) {
	env := mockTarget(t)
	// Agents that already exist in the tenant, owned by other people.
	others := map[string]string{
		env.Mock.SeedAgent("someone-elses-agent", "ACTIVE"):     "ACTIVE",
		env.Mock.SeedAgent("another-team-agent", "SUSPENDED"):   "SUSPENDED",
		env.Mock.SeedAgent("awaiting-approval", "UNDER_REVIEW"): "UNDER_REVIEW",
	}
	snapshot := map[string]string{}
	for id := range others {
		snapshot[id] = fmt.Sprint(env.Mock.Agent(id))
	}
	unchanged := func(*terraform.State) error {
		for id := range others {
			now := env.Mock.Agent(id)
			if now == nil {
				return fmt.Errorf("agent %s was deleted", id)
			}
			if fmt.Sprint(now) != snapshot[id] {
				return fmt.Errorf("agent %s was changed: %v", id, now)
			}
		}
		return nil
	}
	env.Run(t, resource.TestCase{
		CheckDestroy: unchanged,
		Steps: []resource.TestStep{
			{Config: agentConfig(env.Provider, "tfacc-mine", 1), Check: unchanged},
			{Config: agentConfig(env.Provider, "tfacc-mine", 2), Check: unchanged},
			{Config: agentConfig(env.Provider, "tfacc-mine", 3), Check: unchanged},
		},
	})
}

func TestAgent_DeleteBlockedByLinkOutsideTerraform(t *testing.T) {
	env := mockTarget(t)
	var consoleApp string
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				Config: env.Provider + `
resource "verify_agent" "a" {
  display_name = "tfacc-blocked"
}
`,
			},
			{
				// Someone linked an application in the console.
				PreConfig: func() {
					consoleApp = env.Mock.SeedApplication("console-linked", env.Mock.AgentID("tfacc-blocked"))
				},
				Config:      env.Provider,
				ExpectError: regexp.MustCompile(`Agent still has linked applications`),
			},
			{
				// Once the console link is gone, the delete goes through.
				PreConfig: func() { env.Mock.DeleteApplication(consoleApp) },
				Config:    env.Provider,
			},
		},
	})
}

func TestAgent_StatusChangeWithoutEntitlement(t *testing.T) {
	env := mockTarget(t)
	env.Mock.DenyAgentStatusChanges = true
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{{
			Config: env.Provider + `
resource "verify_agent" "a" {
  display_name = "tfacc-noperm"
  status       = "ACTIVE"
}
`,
			ExpectError: regexp.MustCompile(`CSINH2506E`),
		}},
		CheckDestroy: func(*terraform.State) error { return nil },
	})
}

func TestAgent_Validation(t *testing.T) {
	env := mockTarget(t)
	for name, config := range map[string]string{
		"status": `
resource "verify_agent" "a" {
  display_name = "tfacc-x"
  status       = "RETIRED"
}`,
		"empty name": `
resource "verify_agent" "a" {
  display_name = ""
}`,
	} {
		t.Run(name, func(t *testing.T) {
			env.Run(t, resource.TestCase{
				Steps: []resource.TestStep{{
					Config:      env.Provider + config,
					ExpectError: regexp.MustCompile(`(?i)invalid attribute|must be specified`),
				}},
			})
		})
	}
}

func TestAgentLink_DoesNotTakeOverAnotherAgentsLink(t *testing.T) {
	env := mockTarget(t)
	other := env.Mock.SeedAgent("someone-elses-agent", "ACTIVE")
	appID := env.Mock.SeedApplication("their-app", other)
	env.Run(t, resource.TestCase{
		CheckDestroy: func(*terraform.State) error { return nil },
		Steps: []resource.TestStep{{
			Config: env.Provider + fmt.Sprintf(`
resource "verify_agent" "a" {
  display_name = "tfacc-thief"
}

resource "verify_agent_application_link" "l" {
  agent_id       = verify_agent.a.id
  application_id = %q
}
`, appID),
			ExpectError: regexp.MustCompile(`already linked to agent`),
			Check: check(func() error {
				_, props := appProps(env.Mock.Application(appID))
				if props["entityId"] != other {
					return fmt.Errorf("existing link was changed")
				}
				return nil
			}),
		}},
	})
	if _, props := appProps(env.Mock.Application(appID)); props["entityId"] != other {
		t.Fatalf("existing link was changed to %v", props["entityId"])
	}
}

func TestAgentLink_UnlinkLeavesARelinkedApplicationAlone(t *testing.T) {
	env := mockTarget(t)
	name := "tfacc-relinked"
	var other string
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: agentConfig(env.Provider, name, 1)},
			{
				// Someone moves the exchange app to their own agent, then we
				// drop our link to it.
				PreConfig: func() {
					other = env.Mock.SeedAgent("someone-elses-agent", "ACTIVE")
					env.Mock.EditApplication(env.Mock.ApplicationID(name+"-exchange"), func(a map[string]any) {
						_, props := appProps(a)
						props["entityId"] = other
					})
				},
				Config: agentConfig(env.Provider, name, 3),
				Check: check(func() error {
					_, props := appProps(env.Mock.Application(env.Mock.ApplicationID(name + "-exchange")))
					if props["entityId"] != other {
						return fmt.Errorf("someone else's link was removed: %v", props)
					}
					// Release it so destroy can clean up our app.
					env.Mock.EditApplication(env.Mock.ApplicationID(name+"-exchange"), func(a map[string]any) {
						_, props := appProps(a)
						delete(props, "entityType")
						delete(props, "entityId")
					})
					return nil
				}),
			},
		},
	})
}

func TestAgentLink_ApplicationAndLinkChangesInOneApply(t *testing.T) {
	env := mockTarget(t)
	config := func(description, purposes string) string {
		return env.Provider + fmt.Sprintf(`
resource "verify_agent" "a" {
  display_name = "tfacc-concurrent"
}

resource "verify_oidc_application" "app" {
  name        = "tfacc-concurrent-app"
  description = %q
  grant_types = ["client_credentials"]
}

resource "verify_agent_application_link" "l" {
  agent_id       = verify_agent.a.id
  application_id = verify_oidc_application.app.id
  purposes       = %s
}
`, description, purposes)
	}
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: config("v1", `[]`)},
			{
				Config: config("v2", `["agent_id"]`),
				Check: check(func() error {
					a := env.Mock.Application(env.Mock.ApplicationID("tfacc-concurrent-app"))
					if a["description"] != "v2" || fmt.Sprint(a["tags"]) != "[purpose=agent_id]" {
						return fmt.Errorf("a write was lost: description=%v tags=%v", a["description"], a["tags"])
					}
					return nil
				}),
			},
		},
	})
}

// TestAgentOwners sets, changes and clears an agent's owners, which are
// Verify user IDs.
func TestAgentOwners(t *testing.T) {
	env := target(t)
	env.requireAPI(t, "/v1.0/Agents?count=1", "AI agents")
	env.requireAPI(t, "/v2.0/Users?count=1", "Users and groups")
	name := randName("owned")
	config := func(owners string) string {
		return env.Provider + fmt.Sprintf(`
resource "verify_user" "alice" {
  user_name   = "%[1]s-alice"
  given_name  = "Alice"
  family_name = "Owner"
  email       = "%[1]s-alice@example.com"
  notify_type = "NONE"
}

resource "verify_user" "bob" {
  user_name   = "%[1]s-bob"
  given_name  = "Bob"
  family_name = "Owner"
  email       = "%[1]s-bob@example.com"
  notify_type = "NONE"
}

resource "verify_agent" "a" {
  display_name = %[1]q
  owners       = %[2]s
}
`, name, owners)
	}
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				Config: config(`[verify_user.alice.id]`),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("verify_agent.a", tfjsonpath.New("owners"), knownvalue.SetSizeExact(1)),
				},
			},
			{
				Config: config(`[verify_user.alice.id, verify_user.bob.id]`),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("verify_agent.a", tfjsonpath.New("owners"), knownvalue.SetSizeExact(2)),
				},
			},
			{
				Config: config(`[]`),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("verify_agent.a", tfjsonpath.New("owners"), knownvalue.SetSizeExact(0)),
				},
			},
			{
				ResourceName:            "verify_agent.a",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"oauth_clients"},
			},
		},
	})
}
