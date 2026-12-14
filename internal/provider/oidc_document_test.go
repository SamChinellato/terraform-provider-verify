package provider

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
)

func TestApplyExtractRoundTrip(t *testing.T) {
	want := &oidcSpec{
		Name:               "console",
		TemplateID:         customOIDCTemplateID,
		Description:        "desc",
		Enabled:            true,
		ApplicationURL:     "https://example.com/console/",
		RedirectURIs:       []string{"https://example.com/callback"},
		PostLogoutURIs:     []string{"https://example.com/"},
		GrantTypes:         []string{"authorization_code", "token_exchange"},
		RequirePKCE:        true,
		ClientAuthMethod:   "client_secret_basic",
		ConsentAction:      "never_prompt",
		AccessTokenFormat:  "jwt",
		Audiences:          []string{"https://tenant/oauth2/token"},
		IDTokenSigningAlg:  "RS256",
		AccessTokenExpiry:  3600,
		RefreshTokenExpiry: 86400,
		IDTokenClaims:      []claim{{Name: "groups", SourceID: "4", UpdateOnRefresh: true}},
		AccessTokenClaims:  []claim{{Name: "groups", SourceID: "4"}},
		AccessPolicy:       &accessPolicySpec{ID: "2001587", GrantTypes: []string{"refresh_token", "token_exchange"}},
		ClientGroups:       &clientGroupsSpec{TokenExchange: []string{"a"}, Introspect: []string{"a", "b"}},
		IntrospectBy:       "app",
		TokenExchange: &tokenExchangeSpec{
			SubjectTokenTypes:   []string{accessTokenType},
			ActorTokenTypes:     []string{accessTokenType},
			RequestedTokenTypes: []string{"urn:ietf:params:oauth:token-type:jwt"},
			ActorTokenRequired:  true,
			SkipDefaultMayAct:   true,
			ActorCriteria:       "true",
		},
		AuthDetails: &authDetailsSpec{Types: []authDetailType{{Type: "vault:path_access", FilterOption: "none"}}, Restrict: true},
		CIBA:        &cibaSpec{DeliveryMode: "poll", UserAuthChannels: []string{"email", "push"}, ProximityCheck: "disabled"},
	}
	doc := newOIDCDocument()
	apply(doc, want)

	// Round-trip through JSON so numbers become float64, as from the API.
	b, _ := json.Marshal(doc)
	var decoded map[string]any
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatal(err)
	}
	got := extract(decoded, false)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip mismatch\n got: %+v\nwant: %+v", got, want)
	}
}

func TestApplyPreservesUnmanagedFieldsAndFlagTypes(t *testing.T) {
	doc := map[string]any{
		"owners": []any{"someone"},
		"providers": map[string]any{"oidc": map[string]any{
			"requirePkceVerification": true, // bool, not "true"
			"properties": map[string]any{
				"clientId":   "abc",
				"grantTypes": map[string]any{"authorizationCode": "false"},
				"additionalConfig": map[string]any{
					"dpopBoundAccessTokens": false,
				},
			},
		}},
	}
	apply(doc, &oidcSpec{GrantTypes: []string{"authorization_code"}, RequirePKCE: true, IncludeClientIDAud: true, Audiences: []string{"x"}})

	oidc := doc["providers"].(map[string]any)["oidc"].(map[string]any)
	props := oidc["properties"].(map[string]any)
	if doc["owners"] == nil || props["additionalConfig"].(map[string]any)["dpopBoundAccessTokens"] != false {
		t.Error("unmanaged fields were dropped")
	}
	if oidc["requirePkceVerification"] != true {
		t.Errorf("requirePkceVerification = %#v, want bool true", oidc["requirePkceVerification"])
	}
	if g := props["grantTypes"].(map[string]any)["authorizationCode"]; g != "true" {
		t.Errorf("authorizationCode = %#v, want string \"true\"", g)
	}
	auds := oidc["token"].(map[string]any)["audiences"]
	if !reflect.DeepEqual(auds, []any{"x", "abc"}) {
		t.Errorf("audiences = %#v, want client ID appended", auds)
	}
	if got := extract(doc, true).Audiences; !reflect.DeepEqual(got, []string{"x"}) {
		t.Errorf("extracted audiences = %#v, want client ID hidden", got)
	}
}

func TestExtractDefaultsForMissingOptionalSettings(t *testing.T) {
	s := extract(map[string]any{}, false)
	if s.AccessPolicy.ID != "" || len(s.ClientGroups.TokenExchange) != 0 || s.IntrospectBy != "" {
		t.Errorf("unexpected policy/groups: %+v %+v", s.AccessPolicy, s.ClientGroups)
	}
	if !s.AuthDetails.Restrict || !s.AuthDetails.IgnoreUnknown || len(s.AuthDetails.Types) != 0 {
		t.Errorf("auth details defaults = %+v", s.AuthDetails)
	}
	if s.CIBA.DeliveryMode != "poll" || s.CIBA.ProximityCheck != "disabled" {
		t.Errorf("ciba defaults = %+v", s.CIBA)
	}
}

func TestApplyLeavesUnsetOptionalSettingsAlone(t *testing.T) {
	doc := map[string]any{
		"authPolicy": map[string]any{"id": "7"},
		"providers": map[string]any{"oidc": map[string]any{"properties": map[string]any{
			"additionalConfig": map[string]any{
				"clientGroups":        map[string]any{"tokenExchange": []any{"x"}},
				"actorTokenRequired":  true,
				"authDetailTypes":     []any{map[string]any{"type": "t"}},
				"backchannelSettings": map[string]any{"deliveryMode": "poll"},
				"subjectTokenTypes":   []any{"custom"},
			},
		}}},
	}
	before := fmt.Sprint(doc["authPolicy"], doc["providers"].(map[string]any)["oidc"].(map[string]any)["properties"].(map[string]any)["additionalConfig"])
	apply(doc, &oidcSpec{GrantTypes: []string{"token_exchange"}})
	ac := doc["providers"].(map[string]any)["oidc"].(map[string]any)["properties"].(map[string]any)["additionalConfig"].(map[string]any)
	for _, k := range []string{"refreshAttributeMapClaimNames", "refreshIntrospectMapClaimNames", "logoutRedirectURIs", "clientAuthMethod"} {
		delete(ac, k)
	}
	if after := fmt.Sprint(doc["authPolicy"], ac); after != before {
		t.Errorf("unset settings changed:\n before %s\n after  %s", before, after)
	}
}
