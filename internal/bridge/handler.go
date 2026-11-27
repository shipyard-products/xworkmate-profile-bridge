package bridge

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

const (
	DefaultSharedTenantID   = "shared-xworkmate"
	DefaultSharedTenantName = "XWorkmate Shared"
	DefaultTenantDomain     = "xworkmate.svc.plus"
	ProfileScopeUserPrivate = "user_private"
)

var ForbiddenTokenFields = map[string]struct{}{
	"bridge_auth_token": {},
	"bridgeauthtoken":   {},
	"gatewaytoken":      {},
	"vaulttoken":        {},
	"apisixtoken":       {},
}

func ContainsForbiddenTokenField(value any) bool {
	switch typed := value.(type) {
	case map[string]any:
		for key, nested := range typed {
			if _, ok := ForbiddenTokenFields[strings.ToLower(strings.TrimSpace(key))]; ok {
				return true
			}
			if ContainsForbiddenTokenField(nested) {
				return true
			}
		}
	case []any:
		for _, nested := range typed {
			if ContainsForbiddenTokenField(nested) {
				return true
			}
		}
	}
	return false
}

type HandlerConfig struct {
	Verifier *Verifier
	Store    Store
	Vault    VaultService
}

type Handler struct {
	verifier *Verifier
	store    Store
	vault    VaultService
}

func NewHandler(cfg HandlerConfig) *Handler {
	return &Handler{
		verifier: cfg.Verifier,
		store:    cfg.Store,
		vault:    cfg.Vault,
	}
}

func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", h.handleHealthz)
	mux.HandleFunc("GET /readyz", h.handleReadyz)
	mux.HandleFunc("GET /api/auth/xworkmate/profile", h.requireAuth(h.handleGetProfile))
	mux.HandleFunc("GET /api/auth/xworkmate/profile/sync", h.requireAuth(h.handleGetProfileSync))
	mux.HandleFunc("PUT /api/auth/xworkmate/profile", h.requireAuth(h.handlePutProfile))
	mux.HandleFunc("GET /api/auth/xworkmate/secrets", h.requireAuth(h.handleGetSecrets))
	mux.HandleFunc("PUT /api/auth/xworkmate/secrets/{target}", h.requireAuth(h.handlePutSecret))
	mux.HandleFunc("DELETE /api/auth/xworkmate/secrets/{target}", h.requireAuth(h.handleDeleteSecret))
	mux.HandleFunc("POST /api/internal/bridge/credentials/introspect", h.handleIntrospectCredential)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error":   code,
		"message": message,
	})
}

func (h *Handler) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"runtime": "go-origin",
		"service": "xworkmate-profile-bridge",
	})
}

func (h *Handler) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ready",
		"runtime": "go-origin",
	})
}

type authedHandler func(w http.ResponseWriter, r *http.Request, claims *Claims)

func (h *Handler) requireAuth(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rawToken := ExtractBearerToken(r)
		if rawToken == "" {
			writeError(w, http.StatusUnauthorized, "session_token_required", "missing authorization bearer token")
			return
		}
		if h.verifier == nil {
			writeError(w, http.StatusUnauthorized, "verifier_unavailable", "jwt verifier is not configured")
			return
		}
		claims, err := h.verifier.ValidateAccessToken(r.Context(), rawToken)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid_token", "invalid or expired bearer token")
			return
		}
		next(w, r, claims)
	}
}

type accessContext struct {
	TenantID            string
	TenantName          string
	Domain              string
	Edition             string
	MembershipRole      string
	ProfileScope        string
	CanEditIntegrations bool
	CanManageTenant     bool
}

func resolveAccess(r *http.Request, claims *Claims) accessContext {
	tenantID := strings.TrimSpace(r.Header.Get("X-Tenant-ID"))
	if tenantID == "" {
		tenantID = DefaultSharedTenantID
	}
	domain := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if domain == "" {
		domain = strings.TrimSpace(r.Host)
	}
	if domain == "" {
		domain = DefaultTenantDomain
	}
	role := claims.EffectiveRole()
	isAdmin := role == "admin" || role == "root" || role == "superadmin" || role == "operator"
	membershipRole := "user"
	if isAdmin {
		membershipRole = "admin"
	}
	return accessContext{
		TenantID:            tenantID,
		TenantName:          DefaultSharedTenantName,
		Domain:              domain,
		Edition:             "shared_public",
		MembershipRole:      membershipRole,
		ProfileScope:        ProfileScopeUserPrivate,
		CanEditIntegrations: role != "demo" && role != "readonly",
		CanManageTenant:     isAdmin,
	}
}

func buildManagedLocator(access accessContext, userID, target string) (SecretLocator, error) {
	mt, ok := FindManagedSecretTarget(target)
	if !ok {
		return SecretLocator{}, fmt.Errorf("unknown xworkmate secret target: %s", target)
	}
	loc := SecretLocator{
		ID:         strings.Join([]string{"managed", access.TenantID, strings.TrimSpace(userID), access.ProfileScope, mt.Target}, "|"),
		Provider:   "vault",
		SecretPath: fmt.Sprintf("xworkmate/tenants/%s/users/%s", access.TenantID, strings.TrimSpace(userID)),
		SecretKey:  mt.Target,
		Target:     mt.Target,
		Required:   mt.Required,
	}
	NormalizeSecretLocator(&loc)
	return loc, nil
}

func findStoredLocator(profile *Profile, target string) (SecretLocator, bool) {
	if profile == nil {
		return SecretLocator{}, false
	}
	norm := strings.ToLower(strings.TrimSpace(target))
	for _, loc := range profile.SecretLocators {
		if strings.ToLower(strings.TrimSpace(loc.Target)) == norm &&
			strings.TrimSpace(loc.SecretPath) != "" &&
			strings.TrimSpace(loc.SecretKey) != "" {
			NormalizeSecretLocator(&loc)
			return loc, true
		}
	}
	return SecretLocator{}, false
}

func upsertLocator(profile *Profile, loc SecretLocator) {
	NormalizeSecretLocator(&loc)
	for i := range profile.SecretLocators {
		if strings.ToLower(strings.TrimSpace(profile.SecretLocators[i].Target)) == loc.Target {
			profile.SecretLocators[i] = loc
			return
		}
	}
	profile.SecretLocators = append(profile.SecretLocators, loc)
}

func buildTokenConfigured(profile *Profile, vaultStatus map[string]bool) map[string]bool {
	res := map[string]bool{
		"bridge": false,
		"vault":  false,
		"apisix": false,
	}
	if profile != nil {
		if strings.TrimSpace(profile.VaultSecretPath) != "" && strings.TrimSpace(profile.VaultSecretKey) != "" {
			res["bridge"] = true
		}
		for _, loc := range profile.SecretLocators {
			if strings.TrimSpace(loc.SecretPath) == "" || strings.TrimSpace(loc.SecretKey) == "" {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(loc.Target)) {
			case TargetBridgeAuthToken:
				res["bridge"] = true
			case TargetVaultRootToken:
				res["vault"] = true
			case TargetAIGatewayAccessToken:
				res["apisix"] = true
			}
		}
	}
	if len(vaultStatus) > 0 {
		if v, ok := vaultStatus[TargetBridgeAuthToken]; ok {
			res["bridge"] = v
		}
		if v, ok := vaultStatus[TargetVaultRootToken]; ok {
			res["vault"] = v
		}
		if v, ok := vaultStatus[TargetAIGatewayAccessToken]; ok {
			res["apisix"] = v
		}
	}
	return res
}

func buildSecretStatus(loc SecretLocator, configured bool) map[string]any {
	mt, _ := FindManagedSecretTarget(loc.Target)
	state := "missing"
	if configured {
		state = "configured"
	}
	return map[string]any{
		"target":     loc.Target,
		"configured": configured,
		"state":      state,
		"required":   mt.Required || loc.Required,
		"locator": map[string]any{
			"id":         loc.ID,
			"provider":   loc.Provider,
			"secretPath": loc.SecretPath,
			"secretKey":  loc.SecretKey,
			"target":     loc.Target,
			"required":   mt.Required || loc.Required,
		},
	}
}

func buildProfileResponse(access accessContext, profile *Profile, tokenConfigured map[string]bool) map[string]any {
	resolved := map[string]any{
		"BRIDGE_SERVER_URL":  "",
		"bridgeServerOrigin": "",
		"vaultUrl":           "",
		"vaultNamespace":     "",
		"vaultSecretPath":    "",
		"vaultSecretKey":     "",
		"secretLocators":     []SecretLocator{},
		"apisixUrl":          "",
	}
	if profile != nil {
		resolved["BRIDGE_SERVER_URL"] = profile.BridgeServerURL
		resolved["bridgeServerOrigin"] = profile.BridgeServerOrigin
		resolved["vaultUrl"] = profile.VaultURL
		resolved["vaultNamespace"] = profile.VaultNamespace
		resolved["vaultSecretPath"] = profile.VaultSecretPath
		resolved["vaultSecretKey"] = profile.VaultSecretKey
		if profile.SecretLocators != nil {
			resolved["secretLocators"] = profile.SecretLocators
		}
		resolved["apisixUrl"] = profile.ApisixURL
	}
	return map[string]any{
		"edition": access.Edition,
		"tenant": map[string]any{
			"id":     access.TenantID,
			"name":   access.TenantName,
			"domain": access.Domain,
		},
		"membershipRole":      access.MembershipRole,
		"profileScope":        access.ProfileScope,
		"canEditIntegrations": access.CanEditIntegrations,
		"canManageTenant":     access.CanManageTenant,
		"profile":             resolved,
		"tokenConfigured":     tokenConfigured,
	}
}

func (h *Handler) describeSecrets(ctx context.Context, access accessContext, userID string, profile *Profile) ([]map[string]any, map[string]bool, error) {
	secrets := make([]map[string]any, 0, len(ManagedSecretTargets))
	statusByTarget := make(map[string]bool, len(ManagedSecretTargets))

	for _, mt := range ManagedSecretTargets {
		loc, ok := findStoredLocator(profile, mt.Target)
		if !ok {
			var err error
			loc, err = buildManagedLocator(access, userID, mt.Target)
			if err != nil {
				return nil, nil, err
			}
		}
		configured := false
		if h.vault != nil {
			var err error
			configured, err = h.vault.HasSecret(ctx, loc)
			if err != nil {
				return nil, nil, err
			}
		} else {
			_, configured = findStoredLocator(profile, mt.Target)
		}
		statusByTarget[mt.Target] = configured
		secrets = append(secrets, buildSecretStatus(loc, configured))
	}
	return secrets, statusByTarget, nil
}

func (h *Handler) handleGetProfile(w http.ResponseWriter, r *http.Request, claims *Claims) {
	access := resolveAccess(r, claims)
	userID := claims.EffectiveUserID()
	profile, err := h.store.GetProfile(r.Context(), access.TenantID, userID, access.ProfileScope)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "xworkmate_profile_read_failed", "failed to load xworkmate profile")
		return
	}
	var vaultStatus map[string]bool
	if h.vault != nil {
		if _, status, err := h.describeSecrets(r.Context(), access, userID, profile); err == nil {
			vaultStatus = status
		}
	}
	writeJSON(w, http.StatusOK, buildProfileResponse(access, profile, buildTokenConfigured(profile, vaultStatus)))
}

func (h *Handler) handleGetProfileSync(w http.ResponseWriter, r *http.Request, claims *Claims) {
	access := resolveAccess(r, claims)
	userID := claims.EffectiveUserID()
	profile, err := h.store.GetProfile(r.Context(), access.TenantID, userID, access.ProfileScope)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "xworkmate_profile_read_failed", "failed to load xworkmate profile")
		return
	}
	bridgeServerURL := ""
	if profile != nil {
		bridgeServerURL = strings.TrimSpace(profile.BridgeServerURL)
	}
	if bridgeServerURL == "" {
		writeError(w, http.StatusConflict, "bridge_server_url_unavailable", "bridge server url is unavailable")
		return
	}
	credUUID, token, err := h.store.IssueCredential(r.Context(), userID, access.TenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "bridge_credential_unavailable", "failed to issue bridge credential")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"BRIDGE_SERVER_URL": bridgeServerURL,
		"BRIDGE_AUTH_TOKEN": token,
		"bridgeCredential": map[string]any{
			"credentialUuid": credUUID,
			"token":          token,
		},
	})
}

func (h *Handler) handlePutProfile(w http.ResponseWriter, r *http.Request, claims *Claims) {
	access := resolveAccess(r, claims)
	if !access.CanEditIntegrations {
		writeError(w, http.StatusForbidden, "xworkmate_profile_forbidden", "you are not allowed to update integrations")
		return
	}
	var raw map[string]any
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}
	if ContainsForbiddenTokenField(raw) {
		writeError(w, http.StatusBadRequest, "token_persistence_forbidden", "raw token fields cannot be persisted")
		return
	}

	profileVal, ok := raw["profile"]
	if !ok {
		profileVal = raw
	}
	encoded, err := json.Marshal(profileVal)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid profile payload")
		return
	}
	var payload struct {
		BridgeServerURL    string          `json:"BRIDGE_SERVER_URL"`
		BridgeServerOrigin string          `json:"bridgeServerOrigin"`
		VaultURL           string          `json:"vaultUrl"`
		VaultNamespace     string          `json:"vaultNamespace"`
		VaultSecretPath    string          `json:"vaultSecretPath"`
		VaultSecretKey     string          `json:"vaultSecretKey"`
		SecretLocators     []SecretLocator `json:"secretLocators"`
		ApisixURL          string          `json:"apisixUrl"`
	}
	if err := json.Unmarshal(encoded, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid profile payload")
		return
	}

	userID := claims.EffectiveUserID()
	profile := &Profile{
		TenantID:           access.TenantID,
		UserID:             userID,
		Scope:              access.ProfileScope,
		BridgeServerURL:    strings.TrimSpace(payload.BridgeServerURL),
		BridgeServerOrigin: strings.TrimSpace(payload.BridgeServerOrigin),
		VaultURL:           strings.TrimSpace(payload.VaultURL),
		VaultNamespace:     strings.TrimSpace(payload.VaultNamespace),
		VaultSecretPath:    strings.TrimSpace(payload.VaultSecretPath),
		VaultSecretKey:     strings.TrimSpace(payload.VaultSecretKey),
		SecretLocators:     payload.SecretLocators,
		ApisixURL:          strings.TrimSpace(payload.ApisixURL),
	}
	if err := h.store.UpsertProfile(r.Context(), profile); err != nil {
		writeError(w, http.StatusInternalServerError, "xworkmate_profile_write_failed", "failed to save xworkmate profile")
		return
	}
	var vaultStatus map[string]bool
	if h.vault != nil {
		if _, status, err := h.describeSecrets(r.Context(), access, userID, profile); err == nil {
			vaultStatus = status
		}
	}
	writeJSON(w, http.StatusOK, buildProfileResponse(access, profile, buildTokenConfigured(profile, vaultStatus)))
}

func (h *Handler) handleGetSecrets(w http.ResponseWriter, r *http.Request, claims *Claims) {
	access := resolveAccess(r, claims)
	userID := claims.EffectiveUserID()
	profile, err := h.store.GetProfile(r.Context(), access.TenantID, userID, access.ProfileScope)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "xworkmate_profile_read_failed", "failed to load xworkmate profile")
		return
	}
	secrets, statusByTarget, err := h.describeSecrets(r.Context(), access, userID, profile)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "xworkmate_secret_read_failed", "failed to load xworkmate secret status")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"edition":             access.Edition,
		"profileScope":        access.ProfileScope,
		"membershipRole":      access.MembershipRole,
		"canEditIntegrations": access.CanEditIntegrations,
		"canManageTenant":     access.CanManageTenant,
		"tenant": map[string]any{
			"id":     access.TenantID,
			"name":   access.TenantName,
			"domain": access.Domain,
		},
		"secrets":             secrets,
		"tokenConfigured":     buildTokenConfigured(profile, statusByTarget),
		"vaultBackendEnabled": h.vault != nil,
	})
}

func (h *Handler) handlePutSecret(w http.ResponseWriter, r *http.Request, claims *Claims) {
	if h.vault == nil {
		writeError(w, http.StatusServiceUnavailable, "xworkmate_vault_unavailable", "xworkmate vault integration is not configured")
		return
	}
	access := resolveAccess(r, claims)
	if !access.CanEditIntegrations {
		writeError(w, http.StatusForbidden, "xworkmate_secret_forbidden", "you are not allowed to update integrations")
		return
	}
	target := strings.ToLower(strings.TrimSpace(r.PathValue("target")))
	if _, ok := FindManagedSecretTarget(target); !ok {
		writeError(w, http.StatusBadRequest, "xworkmate_secret_unknown_target", "unknown xworkmate secret target")
		return
	}
	var payload struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}
	if strings.TrimSpace(payload.Value) == "" {
		writeError(w, http.StatusBadRequest, "xworkmate_secret_value_required", "secret value is required")
		return
	}

	userID := claims.EffectiveUserID()
	profile, err := h.store.GetProfile(r.Context(), access.TenantID, userID, access.ProfileScope)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "xworkmate_profile_read_failed", "failed to load xworkmate profile")
		return
	}
	if profile == nil {
		profile = &Profile{
			TenantID: access.TenantID,
			UserID:   userID,
			Scope:    access.ProfileScope,
		}
	}
	loc, err := buildManagedLocator(access, userID, target)
	if err != nil {
		writeError(w, http.StatusBadRequest, "xworkmate_secret_unknown_target", err.Error())
		return
	}
	if err := h.vault.WriteSecret(r.Context(), loc, payload.Value); err != nil {
		writeError(w, http.StatusInternalServerError, "xworkmate_secret_write_failed", "failed to persist xworkmate secret")
		return
	}
	upsertLocator(profile, loc)
	if err := h.store.UpsertProfile(r.Context(), profile); err != nil {
		writeError(w, http.StatusInternalServerError, "xworkmate_profile_write_failed", "failed to save xworkmate profile")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":          buildSecretStatus(loc, true),
		"profileScope":    access.ProfileScope,
		"tokenConfigured": buildTokenConfigured(profile, map[string]bool{target: true}),
	})
}

func (h *Handler) handleDeleteSecret(w http.ResponseWriter, r *http.Request, claims *Claims) {
	if h.vault == nil {
		writeError(w, http.StatusServiceUnavailable, "xworkmate_vault_unavailable", "xworkmate vault integration is not configured")
		return
	}
	access := resolveAccess(r, claims)
	if !access.CanEditIntegrations {
		writeError(w, http.StatusForbidden, "xworkmate_secret_forbidden", "you are not allowed to update integrations")
		return
	}
	target := strings.ToLower(strings.TrimSpace(r.PathValue("target")))
	if _, ok := FindManagedSecretTarget(target); !ok {
		writeError(w, http.StatusBadRequest, "xworkmate_secret_unknown_target", "unknown xworkmate secret target")
		return
	}
	userID := claims.EffectiveUserID()
	profile, err := h.store.GetProfile(r.Context(), access.TenantID, userID, access.ProfileScope)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "xworkmate_profile_read_failed", "failed to load xworkmate profile")
		return
	}
	loc, ok := findStoredLocator(profile, target)
	if !ok {
		loc, err = buildManagedLocator(access, userID, target)
		if err != nil {
			writeError(w, http.StatusBadRequest, "xworkmate_secret_unknown_target", err.Error())
			return
		}
	}
	if err := h.vault.DeleteSecret(r.Context(), loc); err != nil {
		writeError(w, http.StatusInternalServerError, "xworkmate_secret_delete_failed", "failed to delete xworkmate secret")
		return
	}
	_, statusByTarget, err := h.describeSecrets(r.Context(), access, userID, profile)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "xworkmate_secret_read_failed", "failed to load xworkmate secret status")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":          buildSecretStatus(loc, false),
		"profileScope":    access.ProfileScope,
		"tokenConfigured": buildTokenConfigured(profile, statusByTarget),
	})
}

func (h *Handler) handleIntrospectCredential(w http.ResponseWriter, r *http.Request) {
	if h.verifier == nil || !h.verifier.HasInternalToken() {
		writeError(w, http.StatusServiceUnavailable, "internal_auth_not_configured", "internal service token is not configured")
		return
	}
	candidate := ExtractInternalToken(r)
	if !h.verifier.ValidateInternalToken(candidate) {
		writeError(w, http.StatusUnauthorized, "invalid_internal_token", "invalid internal service token")
		return
	}
	var payload struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || strings.TrimSpace(payload.Token) == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	cred, err := h.store.IntrospectCredential(r.Context(), payload.Token)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "credential_lookup_failed", "credential lookup failed")
		return
	}
	if cred == nil {
		writeJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active":       true,
		"accountId":    cred.AccountID,
		"tenantId":     cred.TenantID,
		"credentialId": cred.CredentialUUID,
		"status":       cred.Status,
	})
}
