package provider

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
)

const tokenTypeConfig = `
resource "verify_token_type" "aws" {
  name        = "tfacc-aws-sts"
  description = %q
  issuer      = "https://abc.tokens.sts.global.api.aws"
  jwks_uri    = "https://abc.tokens.sts.global.api.aws/.well-known/jwks.json"
}
`

// Create, no drift, update in place, import by name, and a console edit reverted.
func TestTokenType_Lifecycle(t *testing.T) {
	env := mockTarget(t)
	env.Run(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				Config: env.Provider + fmt.Sprintf(tokenTypeConfig, "first"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("verify_token_type.aws", "id"),
					resource.TestCheckResourceAttr("verify_token_type.aws", "search_by", "externalid"),
					resource.TestCheckResourceAttr("verify_token_type.aws", "entity_type", "agent"),
					resource.TestCheckResourceAttr("verify_token_type.aws", "type", "urn:ietf:params:oauth:token-type:jwt"),
				),
			},
			{Config: env.Provider + fmt.Sprintf(tokenTypeConfig, "first"), ConfigPlanChecks: expectAction("verify_token_type.aws", plancheck.ResourceActionNoop)},
			{
				Config:           env.Provider + fmt.Sprintf(tokenTypeConfig, "second"),
				ConfigPlanChecks: expectAction("verify_token_type.aws", plancheck.ResourceActionUpdate),
				Check:            resource.TestCheckResourceAttr("verify_token_type.aws", "description", "second"),
			},
			{
				ResourceName:      "verify_token_type.aws",
				ImportState:       true,
				ImportStateId:     "tfacc-aws-sts",
				ImportStateVerify: true,
			},
			{
				PreConfig: func() {
					env.Mock.EditTokenType(env.Mock.TokenTypeID("tfacc-aws-sts"), func(d map[string]any) {
						d["identityMapping"] = map[string]any{"subjectId": "email", "searchBy": "uid", "entityType": "user", "jitp": false}
					})
				},
				Config:           env.Provider + fmt.Sprintf(tokenTypeConfig, "second"),
				ConfigPlanChecks: expectAction("verify_token_type.aws", plancheck.ResourceActionUpdate),
				Check:            resource.TestCheckResourceAttr("verify_token_type.aws", "search_by", "externalid"),
			},
		},
	})
}
