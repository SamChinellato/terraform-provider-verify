package provider

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/SamChinellato/terraform-provider-verify/internal/client"
	"github.com/SamChinellato/terraform-provider-verify/internal/verifytest"
)

// Tests run against the in-process mock by default. With TF_ACC=1 and
// VERIFY_* set, tests that use target() run against the real tenant instead;
// tests that manipulate the mock use mockTarget() and are skipped.

// testPrefix marks objects created by tests so sweepers can clean them up.
const testPrefix = "tfacc-"

var protoV6Factories = map[string]func() (tfprotov6.ProviderServer, error){
	"verify": providerserver.NewProtocol6WithError(New("test")()),
}

type testEnv struct {
	// Provider is the provider block to prepend to configurations.
	Provider string
	// Mock is the mock tenant, or nil when running against a real tenant.
	Mock *verifytest.Server
	run  func(*testing.T, resource.TestCase)
}

// Run runs a test case, checking afterwards that destroy removed every
// object the test created.
func (e testEnv) Run(t *testing.T, tc resource.TestCase) {
	t.Helper()
	if tc.ProtoV6ProviderFactories == nil {
		tc.ProtoV6ProviderFactories = protoV6Factories
	}
	if tc.CheckDestroy == nil && e.Mock != nil {
		tc.CheckDestroy = func(*terraform.State) error {
			for _, name := range e.Mock.Names() {
				if strings.HasPrefix(name, testPrefix) {
					return fmt.Errorf("%s still exists after destroy", name)
				}
			}
			return nil
		}
	}
	e.run(t, tc)
}

// target returns a test environment for the real tenant when TF_ACC is set,
// and for a fresh mock otherwise.
func target(t *testing.T) testEnv {
	t.Helper()
	if os.Getenv("TF_ACC") != "" {
		for _, v := range []string{"VERIFY_TENANT", "VERIFY_CLIENT_ID", "VERIFY_CLIENT_SECRET"} {
			if os.Getenv(v) == "" {
				t.Fatalf("%s must be set for acceptance tests", v)
			}
		}
		return testEnv{
			Provider: "provider \"verify\" {}\n",
			run:      func(t *testing.T, tc resource.TestCase) { resource.Test(t, tc) },
		}
	}
	return mockTarget(t)
}

// mockTarget returns a test environment backed by a fresh mock. Under TF_ACC
// the test is skipped, since it relies on mock-only hooks.
func mockTarget(t *testing.T) testEnv {
	t.Helper()
	if os.Getenv("TF_ACC") != "" {
		t.Skip("uses the mock tenant")
	}
	mock := verifytest.New(t)
	return testEnv{
		Provider: fmt.Sprintf(`
provider "verify" {
  tenant        = %q
  client_id     = %q
  client_secret = %q
}
`, mock.URL(), verifytest.ClientID, verifytest.ClientSecret),
		Mock: mock,
		run:  func(t *testing.T, tc resource.TestCase) { resource.UnitTest(t, tc) },
	}
}

// requireAPI skips a real-tenant test when the API client can't use an API,
// for example because it lacks the entitlement or the feature is off.
func (e testEnv) requireAPI(t *testing.T, apiPath, what string) {
	t.Helper()
	if e.Mock != nil {
		return
	}
	c, err := client.New(client.Config{
		Tenant:       os.Getenv("VERIFY_TENANT"),
		ClientID:     os.Getenv("VERIFY_CLIENT_ID"),
		ClientSecret: os.Getenv("VERIFY_CLIENT_SECRET"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Probe(context.Background(), apiPath); err != nil {
		t.Skipf("%s not available to this API client: %v", what, err)
	}
}

// randName returns a unique, sweepable name.
func randName(base string) string {
	return testPrefix + base + "-" + acctest.RandStringFromCharSet(6, acctest.CharSetAlphaNum)
}
