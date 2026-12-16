package oidc

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_ProviderConfig_WhenEverySettingIsPresent_IsConfigured(t *testing.T) {
	providerConfig := NewProviderConfig(
		"https://keycloak.example.com/realms/main",
		"databasus",
		"a-secret",
		"",
		"",
	)

	assert.True(t, providerConfig.IsConfigured())
	assert.Equal(t, "https://keycloak.example.com/realms/main", providerConfig.IssuerURL)
	assert.Equal(t, "databasus", providerConfig.ClientID)
}

func Test_ProviderConfig_WhenTheSecretIsMissing_IsNotConfigured(t *testing.T) {
	providerConfig := NewProviderConfig(
		"https://keycloak.example.com/realms/main",
		"databasus",
		"",
		"",
		"",
	)

	assert.False(t, providerConfig.IsConfigured())
}

func Test_ProviderConfig_WhenNothingIsSet_IsNotConfigured(t *testing.T) {
	assert.False(t, NewProviderConfig("", "", "", "", "").IsConfigured())
}

func Test_ProviderConfig_WhenOnlyWhitespaceSurroundsTheValues_TrimsThem(t *testing.T) {
	providerConfig := NewProviderConfig(
		" https://issuer.example.com ",
		" databasus ",
		" a-secret ",
		"",
		"",
	)

	assert.True(t, providerConfig.IsConfigured())
	assert.Equal(t, "https://issuer.example.com", providerConfig.IssuerURL)
	assert.Equal(t, "databasus", providerConfig.ClientID)
}

func Test_ProviderConfig_WhenNoDisplayNameIsSet_FallsBackToANeutralName(t *testing.T) {
	providerConfig := NewProviderConfig("https://issuer.example.com", "databasus", "a-secret", "", "")

	assert.Equal(t, defaultDisplayName, providerConfig.GetDisplayName())
}

func Test_ProviderConfig_WhenADisplayNameIsSet_UsesIt(t *testing.T) {
	providerConfig := NewProviderConfig(
		"https://issuer.example.com",
		"databasus",
		"a-secret",
		"Acme SSO",
		"",
	)

	assert.Equal(t, "Acme SSO", providerConfig.GetDisplayName())
}

func Test_ProviderConfig_WhenGroupsAreListed_ParsesAndNormalizesThem(t *testing.T) {
	providerConfig := NewProviderConfig(
		"https://issuer.example.com",
		"databasus",
		"a-secret",
		"",
		" csm-databasus-user , /csm-databasus-admin ,, ",
	)

	assert.True(t, providerConfig.HasAllowedGroups())
	assert.Equal(
		t,
		[]string{"csm-databasus-user", "csm-databasus-admin"},
		providerConfig.GetAllowedGroups(),
	)
}

func Test_ProviderConfig_WhenNoGroupIsListed_AllowsEveryone(t *testing.T) {
	providerConfig := NewProviderConfig("https://issuer.example.com", "databasus", "a-secret", "", "")

	assert.False(t, providerConfig.HasAllowedGroups())
	assert.Empty(t, providerConfig.GetAllowedGroups())
}

func Test_ProviderConfig_WhenGroupsAreAllowed_AsksForTheGroupsScope(t *testing.T) {
	providerConfig := NewProviderConfig(
		"https://issuer.example.com",
		"databasus",
		"a-secret",
		"",
		"csm-databasus-user",
	)

	assert.Contains(t, providerConfig.getScopes(), "groups")
}

func Test_ProviderConfig_WhenNoGroupIsListed_DoesNotAskForTheGroupsScope(t *testing.T) {
	providerConfig := NewProviderConfig("https://issuer.example.com", "databasus", "a-secret", "", "")

	assert.NotContains(t, providerConfig.getScopes(), "groups")
}
