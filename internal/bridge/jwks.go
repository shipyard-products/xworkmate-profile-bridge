package bridge

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const DefaultAccountsJWKSURL = "https://accounts.svc.plus/.well-known/jwks.json"

// Claims represents the access token claims minted by ai-workspace-services/accounts.
type Claims struct {
	UserID string   `json:"user_id"`
	Sub    string   `json:"sub"`
	Email  string   `json:"email"`
	Roles  []string `json:"roles"`
	Role   string   `json:"role"`
	Exp    int64    `json:"exp"`
	Nbf    int64    `json:"nbf"`
	Iat    int64    `json:"iat"`
}

func (c *Claims) EffectiveUserID() string {
	if c == nil {
		return ""
	}
	if id := strings.TrimSpace(c.UserID); id != "" {
		return id
	}
	return strings.TrimSpace(c.Sub)
}

func (c *Claims) EffectiveRole() string {
	if c == nil {
		return "user"
	}
	if len(c.Roles) > 0 && strings.TrimSpace(c.Roles[0]) != "" {
		return strings.ToLower(strings.TrimSpace(c.Roles[0]))
	}
	if r := strings.TrimSpace(c.Role); r != "" {
		return strings.ToLower(r)
	}
	return "user"
}

type JWK struct {
	KeyType   string `json:"kty"`
	Curve     string `json:"crv"`
	Algorithm string `json:"alg"`
	Use       string `json:"use"`
	KeyID     string `json:"kid"`
	X         string `json:"x"`
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

type VerifierConfig struct {
	JWKSURL       string
	InternalToken string
	CacheTTL      time.Duration
	RefreshMinGap time.Duration
	HTTPClient    *http.Client
	StaticEd25519 map[string]ed25519.PublicKey
	Now           func() time.Time
}

type Verifier struct {
	jwksURL       string
	internalToken string
	cacheTTL      time.Duration
	refreshMinGap time.Duration
	httpClient    *http.Client
	now           func() time.Time

	mu          sync.RWMutex
	keys        map[string]ed25519.PublicKey
	lastFetched time.Time
}

func NewVerifier(cfg VerifierConfig) *Verifier {
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 5 * time.Minute
	}
	if cfg.RefreshMinGap <= 0 {
		cfg.RefreshMinGap = 5 * time.Second
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	keys := make(map[string]ed25519.PublicKey, len(cfg.StaticEd25519))
	for k, pub := range cfg.StaticEd25519 {
		keys[k] = append(ed25519.PublicKey(nil), pub...)
	}
	return &Verifier{
		jwksURL:       strings.TrimSpace(cfg.JWKSURL),
		internalToken: strings.TrimSpace(cfg.InternalToken),
		cacheTTL:      cfg.CacheTTL,
		refreshMinGap: cfg.RefreshMinGap,
		httpClient:    cfg.HTTPClient,
		now:           cfg.Now,
		keys:          keys,
	}
}

func (v *Verifier) HasInternalToken() bool {
	return v != nil && v.internalToken != ""
}

func (v *Verifier) ValidateInternalToken(candidate string) bool {
	if v == nil || v.internalToken == "" || candidate == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(v.internalToken)) == 1
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

func decodeBase64URL(seg string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(seg); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(seg)
}

func (v *Verifier) ValidateAccessToken(ctx context.Context, rawToken string) (*Claims, error) {
	parts := strings.Split(strings.TrimSpace(rawToken), ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed jwt")
	}
	headerBytes, err := decodeBase64URL(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode jwt header: %w", err)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, fmt.Errorf("parse jwt header: %w", err)
	}
	if hdr.Alg != "EdDSA" {
		return nil, fmt.Errorf("unsupported jwt alg: %s", hdr.Alg)
	}

	sigBytes, err := decodeBase64URL(parts[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, errors.New("invalid jwt signature encoding")
	}

	pub, err := v.ed25519Key(ctx, strings.TrimSpace(hdr.Kid))
	if err != nil {
		return nil, err
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	if !ed25519.Verify(pub, signingInput, sigBytes) {
		return nil, errors.New("invalid jwt signature")
	}

	payloadBytes, err := decodeBase64URL(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode jwt payload: %w", err)
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("parse jwt claims: %w", err)
	}

	nowSec := v.now().Unix()
	if claims.Exp > 0 && nowSec >= claims.Exp {
		return nil, errors.New("jwt expired")
	}
	if claims.Nbf > 0 && nowSec < claims.Nbf {
		return nil, errors.New("jwt not active yet")
	}
	uid := claims.EffectiveUserID()
	if uid == "" || uid == "system" {
		return nil, errors.New("jwt missing user_id")
	}
	return &claims, nil
}

func (v *Verifier) ed25519Key(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	now := v.now()
	v.mu.RLock()
	pub, ok := v.pickKeyLocked(kid)
	expired := v.jwksURL != "" && (v.lastFetched.IsZero() || now.Sub(v.lastFetched) > v.cacheTTL)
	canRefresh := v.jwksURL != "" && (v.lastFetched.IsZero() || now.Sub(v.lastFetched) >= v.refreshMinGap)
	v.mu.RUnlock()

	if ok && !expired {
		return pub, nil
	}
	if canRefresh {
		if err := v.refreshJWKS(ctx); err == nil {
			v.mu.RLock()
			pub, ok = v.pickKeyLocked(kid)
			v.mu.RUnlock()
			if ok {
				return pub, nil
			}
		} else if ok {
			return pub, nil
		}
	} else if ok {
		return pub, nil
	}
	return nil, fmt.Errorf("signing key %q not found", kid)
}

func (v *Verifier) pickKeyLocked(kid string) (ed25519.PublicKey, bool) {
	if kid != "" {
		pub, ok := v.keys[kid]
		return pub, ok
	}
	if len(v.keys) == 1 {
		for _, pub := range v.keys {
			return pub, true
		}
	}
	return nil, false
}

func (v *Verifier) refreshJWKS(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	var doc JWKS
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return err
	}
	parsed := make(map[string]ed25519.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.KeyType != "OKP" || k.Curve != "Ed25519" || strings.TrimSpace(k.KeyID) == "" {
			continue
		}
		raw, err := decodeBase64URL(k.X)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		parsed[strings.TrimSpace(k.KeyID)] = ed25519.PublicKey(raw)
	}
	v.mu.Lock()
	for kid, pub := range parsed {
		v.keys[kid] = pub
	}
	v.lastFetched = v.now()
	v.mu.Unlock()
	return nil
}

func ExtractBearerToken(r *http.Request) string {
	if authHeader := r.Header.Get("Authorization"); strings.HasPrefix(authHeader, "Bearer ") {
		if tok := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer ")); tok != "" {
			return tok
		}
	}
	if c, err := r.Cookie("xc_session"); err == nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value)
	}
	return ""
}

func ExtractInternalToken(r *http.Request) string {
	if tok := strings.TrimSpace(r.Header.Get("X-Internal-Service-Token")); tok != "" {
		return tok
	}
	if tok := strings.TrimSpace(r.Header.Get("X-Service-Token")); tok != "" {
		return tok
	}
	if authHeader := r.Header.Get("Authorization"); strings.HasPrefix(authHeader, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	}
	return ""
}
