package provider

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/SamChinellato/terraform-provider-verify/internal/client"
)

// Sweepers delete objects left in the real tenant by interrupted acceptance
// tests. They only touch names starting with testPrefix.
//
//	make sweep   # go test ./internal/provider -sweep=all

func TestMain(m *testing.M) {
	resource.TestMain(m)
}

func init() {
	resource.AddTestSweepers("verify_oidc_application", &resource.Sweeper{
		Name: "verify_oidc_application",
		F: sweep(func(ctx context.Context, c *client.Client) error {
			apps, err := c.ListApplications(ctx)
			if err != nil {
				return err
			}
			for _, a := range apps {
				if strings.HasPrefix(a.Name, testPrefix) {
					fmt.Println("deleting application", a.Name)
					if err := c.DeleteApplication(ctx, a.ID); err != nil {
						return err
					}
				}
			}
			return nil
		}),
	})
	// Runs after applications are swept, since Verify won't delete an agent
	// that still has linked applications.
	resource.AddTestSweepers("verify_agent", &resource.Sweeper{
		Name:         "verify_agent",
		Dependencies: []string{"verify_oidc_application"},
		F: sweep(func(ctx context.Context, c *client.Client) error {
			if err := c.Probe(ctx, "/v1.0/Agents?count=1"); err != nil {
				fmt.Println("skipping agents:", err)
				return nil
			}
			agents, err := c.ListAgents(ctx)
			if err != nil {
				return err
			}
			for _, a := range agents {
				if strings.HasPrefix(a.DisplayName, testPrefix) {
					fmt.Println("deleting agent", a.DisplayName)
					if err := c.DeleteAgent(ctx, a.ID); err != nil {
						return err
					}
				}
			}
			return nil
		}),
	})
	resource.AddTestSweepers("verify_group", &resource.Sweeper{
		Name: "verify_group",
		F: sweep(func(ctx context.Context, c *client.Client) error {
			if err := c.Probe(ctx, "/v2.0/Groups?count=1"); err != nil {
				fmt.Println("skipping:", err)
				return nil
			}
			groups, err := c.ListGroups(ctx, fmt.Sprintf("displayName sw %q", testPrefix))
			if err != nil {
				return err
			}
			for _, g := range groups {
				if strings.HasPrefix(g.DisplayName, testPrefix) {
					fmt.Println("deleting group", g.DisplayName)
					if err := c.DeleteGroup(ctx, g.ID); err != nil {
						return err
					}
				}
			}
			return nil
		}),
	})
	resource.AddTestSweepers("verify_user", &resource.Sweeper{
		Name:         "verify_user",
		Dependencies: []string{"verify_group"},
		F: sweep(func(ctx context.Context, c *client.Client) error {
			if err := c.Probe(ctx, "/v2.0/Users?count=1"); err != nil {
				fmt.Println("skipping:", err)
				return nil
			}
			users, err := c.ListUsers(ctx, fmt.Sprintf("userName sw %q", testPrefix))
			if err != nil {
				return err
			}
			for _, u := range users {
				if strings.HasPrefix(u.UserName, testPrefix) {
					fmt.Println("deleting user", u.UserName)
					if err := c.DeleteUser(ctx, u.ID); err != nil {
						return err
					}
				}
			}
			return nil
		}),
	})
}

func sweep(f func(context.Context, *client.Client) error) func(string) error {
	return func(string) error {
		c, err := client.New(client.Config{
			Tenant:       os.Getenv("VERIFY_TENANT"),
			ClientID:     os.Getenv("VERIFY_CLIENT_ID"),
			ClientSecret: os.Getenv("VERIFY_CLIENT_SECRET"),
			UserAgent:    "terraform-provider-verify-sweeper",
		})
		if err != nil {
			return err
		}
		return f(context.Background(), c)
	}
}
