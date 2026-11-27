package bridge

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	TargetBridgeAuthToken      = "bridge_auth_token"
	TargetVaultRootToken       = "vault_root_token"
	TargetAIGatewayAccessToken = "ai_gateway_access_token"
	TargetOllamaCloudAPIKey    = "ollama_cloud_api_key"
)

type ManagedSecretTarget struct {
	Target            string
	Required          bool
	TokenConfiguredID string
}

var ManagedSecretTargets = []ManagedSecretTarget{
	{Target: TargetBridgeAuthToken, Required: true, TokenConfiguredID: "bridge"},
	{Target: TargetVaultRootToken, Required: false, TokenConfiguredID: "vault"},
	{Target: TargetAIGatewayAccessToken, Required: false, TokenConfiguredID: "apisix"},
	{Target: TargetOllamaCloudAPIKey, Required: false, TokenConfiguredID: ""},
}

func FindManagedSecretTarget(target string) (ManagedSecretTarget, bool) {
	norm := strings.ToLower(strings.TrimSpace(target))
	for _, candidate := range ManagedSecretTargets {
		if candidate.Target == norm {
			return candidate, true
		}
	}
	return ManagedSecretTarget{}, false
}

type Profile struct {
	TenantID           string          `json:"tenantId"`
	UserID             string          `json:"userId"`
	Scope              string          `json:"scope"`
	BridgeServerURL    string          `json:"BRIDGE_SERVER_URL"`
	BridgeServerOrigin string          `json:"bridgeServerOrigin"`
	VaultURL           string          `json:"vaultUrl"`
	VaultNamespace     string          `json:"vaultNamespace"`
	VaultSecretPath    string          `json:"vaultSecretPath"`
	VaultSecretKey     string          `json:"vaultSecretKey"`
	SecretLocators     []SecretLocator `json:"secretLocators"`
	ApisixURL          string          `json:"apisixUrl"`
	UpdatedAt          time.Time       `json:"updatedAt"`
}

type BridgeCredential struct {
	CredentialUUID string
	AccountID      string
	TenantID       string
	TokenHash      string
	TokenPrefix    string
	Status         string
	UpdatedAt      time.Time
}

type Store interface {
	GetProfile(ctx context.Context, tenantID, userID, scope string) (*Profile, error)
	UpsertProfile(ctx context.Context, profile *Profile) error
	IssueCredential(ctx context.Context, userID, tenantID string) (credentialUUID string, token string, err error)
	IntrospectCredential(ctx context.Context, token string) (*BridgeCredential, error)
}

type MemoryStore struct {
	pepper string

	mu          sync.RWMutex
	profiles    map[string]*Profile
	credentials map[string]*BridgeCredential // keyed by userID|tenantID
	byTokenHash map[string]*BridgeCredential
}

func NewMemoryStore(pepper string) *MemoryStore {
	return &MemoryStore{
		pepper:      strings.TrimSpace(pepper),
		profiles:    make(map[string]*Profile),
		credentials: make(map[string]*BridgeCredential),
		byTokenHash: make(map[string]*BridgeCredential),
	}
}

func profileKey(tenantID, userID, scope string) string {
	return strings.TrimSpace(tenantID) + "|" + strings.TrimSpace(userID) + "|" + strings.TrimSpace(scope)
}

func cloneProfile(p *Profile) *Profile {
	if p == nil {
		return nil
	}
	cp := *p
	if len(p.SecretLocators) > 0 {
		cp.SecretLocators = make([]SecretLocator, len(p.SecretLocators))
		copy(cp.SecretLocators, p.SecretLocators)
	} else {
		cp.SecretLocators = []SecretLocator{}
	}
	return &cp
}

func (s *MemoryStore) GetProfile(_ context.Context, tenantID, userID, scope string) (*Profile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.profiles[profileKey(tenantID, userID, scope)]
	if !ok {
		return nil, nil
	}
	return cloneProfile(p), nil
}

func (s *MemoryStore) UpsertProfile(_ context.Context, profile *Profile) error {
	if profile == nil {
		return fmt.Errorf("profile is required")
	}
	cp := cloneProfile(profile)
	cp.UpdatedAt = time.Now().UTC()
	for i := range cp.SecretLocators {
		NormalizeSecretLocator(&cp.SecretLocators[i])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profiles[profileKey(cp.TenantID, cp.UserID, cp.Scope)] = cp
	return nil
}

func (s *MemoryStore) hashToken(token string) string {
	if s.pepper != "" {
		mac := hmac.New(sha256.New, []byte(s.pepper))
		_, _ = mac.Write([]byte(token))
		return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func newRandomToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "xwm_" + base64.RawURLEncoding.EncodeToString(raw), nil
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func (s *MemoryStore) IssueCredential(_ context.Context, userID, tenantID string) (string, string, error) {
	token, err := newRandomToken()
	if err != nil {
		return "", "", err
	}
	tokenHash := s.hashToken(token)
	key := strings.TrimSpace(userID) + "|" + strings.TrimSpace(tenantID)

	s.mu.Lock()
	defer s.mu.Unlock()

	var credUUID string
	if existing, ok := s.credentials[key]; ok {
		credUUID = existing.CredentialUUID
		delete(s.byTokenHash, existing.TokenHash)
	} else {
		credUUID, err = newUUIDv4()
		if err != nil {
			return "", "", err
		}
	}

	cred := &BridgeCredential{
		CredentialUUID: credUUID,
		AccountID:      strings.TrimSpace(userID),
		TenantID:       strings.TrimSpace(tenantID),
		TokenHash:      tokenHash,
		TokenPrefix:    token[:8],
		Status:         "active",
		UpdatedAt:      time.Now().UTC(),
	}
	s.credentials[key] = cred
	s.byTokenHash[tokenHash] = cred
	return credUUID, token, nil
}

func (s *MemoryStore) IntrospectCredential(_ context.Context, token string) (*BridgeCredential, error) {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return nil, nil
	}
	hash := s.hashToken(trimmed)

	s.mu.RLock()
	defer s.mu.RUnlock()
	cred, ok := s.byTokenHash[hash]
	if !ok || cred.Status != "active" {
		return nil, nil
	}
	cp := *cred
	return &cp, nil
}
