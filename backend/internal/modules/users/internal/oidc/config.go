package oidc

import (
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
)

const defaultDisplayName = "Single sign-on"

// ProviderConfig describes the one OpenID Connect provider an instance may offer for single
// sign-on. The secret stays unexported so it cannot reach a response or a log line by being
// carried along with the rest of the configuration.
type ProviderConfig struct {
	IssuerURL    string
	ClientID     string
	clientSecret string
	displayName  string

	// An empty set lets every person the provider authenticates sign in; a
	// non-empty one admits only those carrying at least one of its groups.
	allowedGroups []string
}

// NewProviderConfig builds the configuration from the environment's raw values. An empty
// issuer URL, client ID or client secret leaves the provider unconfigured.
func NewProviderConfig(
	issuerURL, clientID, clientSecret, displayName, allowedGroups string,
) ProviderConfig {
	return ProviderConfig{
		IssuerURL:     strings.TrimSpace(issuerURL),
		ClientID:      strings.TrimSpace(clientID),
		clientSecret:  strings.TrimSpace(clientSecret),
		displayName:   strings.TrimSpace(displayName),
		allowedGroups: ParseAllowedGroups(allowedGroups),
	}
}

// Keycloak writes a group as the path it has in the tree, so the same group an
// operator calls "csm-databasus-user" arrives as "/csm-databasus-user". Both
// spellings mean the group, so both are accepted here and in the claim.
func ParseAllowedGroups(configured string) []string {
	var allowedGroups []string

	for group := range strings.SplitSeq(configured, ",") {
		if normalized := NormalizeGroup(group); normalized != "" {
			allowedGroups = append(allowedGroups, normalized)
		}
	}

	return allowedGroups
}

func NormalizeGroup(group string) string {
	return strings.TrimPrefix(strings.TrimSpace(group), "/")
}

func (c ProviderConfig) IsConfigured() bool {
	return c.IssuerURL != "" && c.ClientID != "" && c.clientSecret != ""
}

func (c ProviderConfig) GetAllowedGroups() []string {
	return c.allowedGroups
}

func (c ProviderConfig) HasAllowedGroups() bool {
	return len(c.allowedGroups) > 0
}

func (c ProviderConfig) GetDisplayName() string {
	if c.displayName == "" {
		return defaultDisplayName
	}

	return c.displayName
}

func (c ProviderConfig) GetIssuerURL() string {
	return c.IssuerURL
}

// An instance that names no group admits everyone the provider authenticates;
// one that names any admits only a member of at least one of them.
func (c ProviderConfig) isGroupAllowed(claimedGroups []string) bool {
	if !c.HasAllowedGroups() {
		return true
	}

	for _, claimedGroup := range claimedGroups {
		if slices.Contains(c.allowedGroups, NormalizeGroup(claimedGroup)) {
			return true
		}
	}

	return false
}

// The groups claim is only asked for when it decides something, so an instance
// without an allowed group keeps working against a provider that has no such
// scope and would reject the request for it.
func (c ProviderConfig) getScopes() []string {
	scopes := []string{oidc.ScopeOpenID, "profile", "email"}

	if c.HasAllowedGroups() {
		scopes = append(scopes, "groups")
	}

	return scopes
}

// The secret stays unexported so it cannot reach a response or a log line by
// being carried along with the rest of the configuration.
func (c ProviderConfig) getClientSecret() string {
	return c.clientSecret
}
