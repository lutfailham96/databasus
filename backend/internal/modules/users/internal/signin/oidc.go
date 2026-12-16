package signin

import (
	"context"
	"log/slog"

	"databasus-backend/internal/modules/users/internal/accounts"
	"databasus-backend/internal/modules/users/internal/identity"
	usersoidc "databasus-backend/internal/modules/users/internal/oidc"
)

// OIDCStartRequest names the address the provider returns the browser to.
type OIDCStartRequest struct {
	RedirectURI string
}

// OIDCSignInRequest carries back what the provider's authorization page handed to the browser
// together with the state this instance issued when the sign-in started.
type OIDCSignInRequest struct {
	State       string
	Code        string
	RedirectURI string
}

// OIDCStart is what a sign-in start hands to the browser: the provider's authorization page and
// the state that completes the sign-in here later.
type OIDCStart struct {
	AuthorizationURL string
	State            string
}

// StartOIDCSignIn answers the authorization URL of the configured provider. The state inside it
// keys an attempt that holds the code verifier and the nonce on this instance alone; it is
// single use and lives ten minutes.
func (s *Service) StartOIDCSignIn(ctx context.Context, request OIDCStartRequest) (OIDCStart, error) {
	if !s.oidc.IsConfigured() {
		return OIDCStart{}, ErrOAuthNotConfigured
	}

	provider, err := usersoidc.NewProvider(ctx, s.oidc, request.RedirectURI)
	if err != nil {
		s.logger.WarnContext(ctx, "oidc sign-in start refused by the provider", slog.Any("error", err))

		return OIDCStart{}, ErrOAuthFailed
	}

	state, attempt, err := s.oidcAttempts.Issue(ctx, request.RedirectURI)
	if err != nil {
		return OIDCStart{}, err
	}

	return OIDCStart{
		AuthorizationURL: provider.GetAuthorizationURL(state, attempt),
		State:            state,
	}, nil
}

// SignInWithOIDC issues the session directly, even when the instance requires the second factor:
// the provider has verified the user, and the code would go to the address it vouched for.
func (s *Service) SignInWithOIDC(ctx context.Context, request OIDCSignInRequest) (Session, error) {
	if !s.oidc.IsConfigured() {
		return Session{}, ErrOAuthNotConfigured
	}

	attempt, err := s.oidcAttempts.Spend(ctx, request.State)
	if err != nil {
		return Session{}, err
	}

	if attempt == nil || attempt.RedirectURI != request.RedirectURI {
		return Session{}, ErrOAuthFailed
	}

	provider, err := usersoidc.NewProvider(ctx, s.oidc, attempt.RedirectURI)
	if err != nil {
		s.logger.WarnContext(ctx, "oidc sign-in refused by the provider", slog.Any("error", err))

		return Session{}, ErrOAuthFailed
	}

	verifiedIdentity, err := provider.VerifyAuthorizationCode(ctx, request.Code, *attempt)
	if err != nil {
		s.logger.WarnContext(ctx, "oidc sign-in refused by the provider", slog.Any("error", err))

		return Session{}, ErrOAuthFailed
	}

	var signedInUser accounts.UserRecord

	err = s.transactor.Transaction(ctx, func(ctx context.Context) error {
		signedInUser, err = s.findOrCreateOIDCUser(ctx, verifiedIdentity)

		return err
	})
	if err != nil {
		return Session{}, err
	}

	s.logger.InfoContext(ctx, "user signed in",
		slog.String("user_id", signedInUser.ID.String()), slog.String("provider", "oidc"))

	return s.issueSession(ctx, signedInUser)
}

// findOrCreateOIDCUser signs in the user linked to the OpenID Connect identity. Otherwise the
// user with the same verified address gets the identity linked. Otherwise a new user is created
// under the rules of sign-up.
func (s *Service) findOrCreateOIDCUser(
	ctx context.Context,
	verifiedIdentity usersoidc.VerifiedIdentity,
) (accounts.UserRecord, error) {
	issuerURL := s.oidc.GetIssuerURL()

	linkedUser, isFound, err := s.accounts.GetRecordByOIDCIdentity(ctx, issuerURL, verifiedIdentity.Subject)
	if err != nil {
		return accounts.UserRecord{}, err
	}

	if isFound {
		return s.signInLinkedUser(ctx, "single sign-on", linkedUser)
	}

	userWithEmail, isFound, err := s.accounts.GetRecordByEmail(ctx, verifiedIdentity.Email)
	if err != nil {
		return accounts.UserRecord{}, err
	}

	if isFound {
		return s.linkOIDCUser(ctx, userWithEmail, verifiedIdentity)
	}

	return s.createOIDCUser(ctx, verifiedIdentity)
}

func (s *Service) linkOIDCUser(
	ctx context.Context,
	user accounts.UserRecord,
	verifiedIdentity usersoidc.VerifiedIdentity,
) (accounts.UserRecord, error) {
	if user.Status == identity.StatusInactive {
		return accounts.UserRecord{}, ErrUserDeactivated
	}

	err := s.accounts.LinkOIDCIdentity(
		ctx,
		user.ID,
		s.oidc.GetIssuerURL(),
		verifiedIdentity.Subject,
	)
	if err != nil {
		return accounts.UserRecord{}, err
	}

	err = s.recordAuditEvent(
		ctx,
		user,
		"Single sign-on identity linked to the user: "+user.Email,
	)
	if err != nil {
		return accounts.UserRecord{}, err
	}

	return user, nil
}

func (s *Service) createOIDCUser(
	ctx context.Context,
	verifiedIdentity usersoidc.VerifiedIdentity,
) (accounts.UserRecord, error) {
	issuerURL := s.oidc.GetIssuerURL()

	createdUser, err := s.accounts.CreateUserClaimingEmptyInstance(ctx, accounts.NewUser{
		Email:          verifiedIdentity.Email,
		Name:           verifiedIdentity.Name,
		HashedPassword: nil,
		OrdinaryRole:   identity.RoleMember,

		OidcIssuer:  &issuerURL,
		OidcSubject: &verifiedIdentity.Subject,

		CheckOrdinaryUserAllowed: s.checkRegistrationOpen,
	})
	if err != nil {
		return accounts.UserRecord{}, err
	}

	err = s.recordAuditEvent(
		ctx,
		createdUser,
		"User registered with single sign-on: "+createdUser.Email,
	)
	if err != nil {
		return accounts.UserRecord{}, err
	}

	return createdUser, nil
}
