package provider

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
)

// The kill-switch objects wired as the tf-automation kill-switch module uses them.
const signalsConfig = `
resource "verify_playbook" "suspend" {
  reference   = "tfacc_suspend_agent"
  name        = "tfacc suspend agent"
  description = %q
  model = jsonencode({
    propertiesSchemaVersion = "5.2"
    model = [
      { id = "node-1-Start", name = "Start", taskType = "Start", next = { node = "node-2" }, position = { x = 200, y = 50 } },
      { id = "node-2", name = "Suspend", taskType = "ModifyAgentStatus", input = { status = "SUSPENDED", agentId = "@context.subject.sub_id.agent.id@" }, output = ["agentStatus"], next = { node = "node-9-End" }, position = { x = 200, y = 200 } },
      { id = "node-9-End", name = "End", taskType = "End", position = { x = 200, y = 350 } },
    ]
  })
}

resource "verify_event_type" "dangerous" {
  uri       = "urn:tfacc:agent:dangerous_action"
  name      = "tfacc dangerous action"
  schema    = jsonencode({ type = "object", properties = { rule = { type = "string" } }, required = ["rule"] })
  playbooks = [verify_playbook.suspend.reference]
}

resource "verify_keyservice_secret" "tx" {
  name             = "tfacc_tx_secret"
  description      = "tfacc"
  value_wo         = %q
  value_wo_version = %d
}

resource "verify_signal_stream" "s" {
  name                = "tfacc-stream"
  description         = "tfacc"
  metadata_url        = "https://tx.example.test/.well-known/ssf-configuration"
  client_id           = "tx-client"
  client_secret_name  = verify_keyservice_secret.tx.name
  token_discovery_url = "https://tenant.example.test/oauth2/.well-known/openid-configuration"
  events_requested    = [verify_event_type.dangerous.uri]
}
`

func TestSignals_CreateUpdateAndShape(t *testing.T) {
	env := mockTarget(t)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				Config: env.Provider + fmt.Sprintf(signalsConfig, "v1", "first-secret", 1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("verify_playbook.suspend", "status", "deployed"),
					resource.TestCheckResourceAttr("verify_event_type.dangerous", "playbooks.0", "tfacc_suspend_agent"),
					resource.TestCheckResourceAttr("verify_signal_stream.s", "status", "enabled"),
					resource.TestCheckResourceAttrSet("verify_signal_stream.s", "push_endpoint"),
					resource.TestCheckNoResourceAttr("verify_keyservice_secret.tx", "value_wo"),
					check(func() error {
						if v := env.Mock.SecretDoc("default", "tfacc_tx_secret")["value"]; v != "first-secret" {
							return fmt.Errorf("secret value not sent: %v", v)
						}
						return nil
					}),
				),
			},
			{
				// Playbook description changes in place and stays deployed (no re-publish error).
				Config:           env.Provider + fmt.Sprintf(signalsConfig, "v2", "first-secret", 1),
				ConfigPlanChecks: expectAction("verify_playbook.suspend", plancheck.ResourceActionUpdate),
				Check:            resource.TestCheckResourceAttr("verify_playbook.suspend", "status", "deployed"),
			},
			{
				// Same config: no diff (model JSON and the reference Verify adds are not drift).
				Config:           env.Provider + fmt.Sprintf(signalsConfig, "v2", "first-secret", 1),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			{
				// A new secret value only goes out when the version changes.
				Config:           env.Provider + fmt.Sprintf(signalsConfig, "v2", "second-secret", 2),
				ConfigPlanChecks: expectAction("verify_keyservice_secret.tx", plancheck.ResourceActionUpdate),
				Check: check(func() error {
					if v := env.Mock.SecretDoc("default", "tfacc_tx_secret")["value"]; v != "second-secret" {
						return fmt.Errorf("rotated value not sent: %v", v)
					}
					return nil
				}),
			},
			{
				ResourceName:      "verify_event_type.dangerous",
				ImportState:       true,
				ImportStateId:     "urn:tfacc:agent:dangerous_action",
				ImportStateVerify: true,
			},
			{
				ResourceName:                         "verify_playbook.suspend",
				ImportState:                          true,
				ImportStateId:                        "tfacc_suspend_agent",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "reference",
			},
		},
	})
}

func TestSignals_EventTypeEditedInConsoleIsReverted(t *testing.T) {
	env := mockTarget(t)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{Config: env.Provider + fmt.Sprintf(signalsConfig, "v1", "s", 1)},
			{
				// Someone detaches the suspend playbook in the console: the plan re-attaches it.
				PreConfig: func() {
					env.Mock.EditEventType(env.Mock.EventTypeIDByURI("urn:tfacc:agent:dangerous_action"), func(d map[string]any) {
						d["receivedEventActions"] = []any{}
					})
				},
				Config:           env.Provider + fmt.Sprintf(signalsConfig, "v1", "s", 1),
				ConfigPlanChecks: expectAction("verify_event_type.dangerous", plancheck.ResourceActionUpdate),
				Check:            resource.TestCheckResourceAttr("verify_event_type.dangerous", "playbooks.#", "1"),
			},
		},
	})
}

func TestSignals_PlaybookStringInputRejected(t *testing.T) {
	env := mockTarget(t)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{{
			Config: env.Provider + `
resource "verify_playbook" "bad" {
  reference = "tfacc_bad"
  name      = "bad"
  model     = jsonencode({ model = [{ id = "n", taskType = "ModifyAgentStatus", input = "{'status': 'SUSPENDED'}" }] })
}`,
			ExpectError: regexp.MustCompile(`(?s)Mismatched datatype in 'input'`),
		}},
	})
}
