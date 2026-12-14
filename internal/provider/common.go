package provider

import (
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/SamChinellato/terraform-provider-verify/internal/client"
)

// clientFrom extracts the API client from provider data passed to a resource
// or data source. It returns nil without error before the provider is
// configured, which the framework does during validation.
func clientFrom(data any, diags *diag.Diagnostics) *client.Client {
	if data == nil {
		return nil
	}
	c, ok := data.(*client.Client)
	if !ok {
		diags.AddError("Unexpected provider data", fmt.Sprintf("expected *client.Client, got %T", data))
		return nil
	}
	return c
}
