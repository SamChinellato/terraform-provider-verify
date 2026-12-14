package provider

import (
	"context"
	"testing"

	"github.com/SamChinellato/terraform-provider-verify/internal/client"
	"github.com/SamChinellato/terraform-provider-verify/internal/verifytest"
)

// TestAgentLinkWriteGuards calls the link's write path directly, covering
// races a Terraform test step can't schedule, such as an application being
// relinked between refresh and apply.
func TestAgentLinkWriteGuards(t *testing.T) {
	mock := verifytest.New(t)
	c, err := client.New(client.Config{Tenant: mock.URL(), ClientID: verifytest.ClientID, ClientSecret: verifytest.ClientSecret})
	if err != nil {
		t.Fatal(err)
	}
	r := &agentLinkResource{client: c}
	ctx := context.Background()
	ours := mock.SeedAgent("tfacc-ours", "ACTIVE")
	theirs := mock.SeedAgent("theirs", "ACTIVE")
	linkedTo := func(appID string) any {
		_, props := appProps(mock.Application(appID))
		return props["entityId"]
	}

	// Unlinking an application that now belongs to another agent is a no-op.
	app := mock.SeedApplication("relinked", theirs)
	if err := r.write(ctx, app, "", ours, nil); err != nil {
		t.Fatal(err)
	}
	if linkedTo(app) != theirs {
		t.Errorf("unlink removed another agent's link")
	}

	// Linking an application that belongs to another agent fails.
	if err := r.write(ctx, app, ours, "", nil); err == nil || linkedTo(app) != theirs {
		t.Errorf("link took over another agent's application (err=%v)", err)
	}

	// Our own link is replaced and removed normally.
	mine := mock.SeedApplication("mine", "")
	if err := r.write(ctx, mine, ours, "", []string{"agent_id"}); err != nil || linkedTo(mine) != ours {
		t.Fatalf("link failed: %v", err)
	}
	if err := r.write(ctx, mine, "", ours, nil); err != nil || linkedTo(mine) != nil {
		t.Fatalf("unlink failed: %v, linked to %v", err, linkedTo(mine))
	}
	if tags := mock.Application(mine)["tags"]; len(tags.([]any)) != 0 {
		t.Errorf("purpose tag left behind: %v", tags)
	}
}
