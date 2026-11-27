package bridge

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func signTestJWT(t *testing.T, priv ed25519.PrivateKey, kid string, claims Claims) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT", "kid": kid})
	claimsBytes, _ := json.Marshal(claims)
	h := base64.RawURLEncoding.EncodeToString(hdrBytes)
	p := base64.RawURLEncoding.EncodeToString(claimsBytes)
	sig := ed25519.Sign(priv, []byte(h+"."+p))
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func newTestJWKSServer(t *testing.T, kid string, pub ed25519.PublicKey) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(JWKS{
			Keys: []JWK{{
				KeyType:   "OKP",
				Curve:     "Ed25519",
				Algorithm: "EdDSA",
				Use:       "sig",
				KeyID:     kid,
				X:         base64.RawURLEncoding.EncodeToString(pub),
			}},
		})
	}))
}

func newTestVaultServer(t *testing.T, expectedToken string) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	kv := make(map[string]map[string]string)

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != expectedToken {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/secret/data/"):
			keyPath := strings.TrimPrefix(r.URL.Path, "/v1/secret/data/")
			if r.Method == http.MethodGet {
				data, ok := kv[keyPath]
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{"data": data},
				})
				return
			}
			if r.Method == http.MethodPost {
				var body struct {
					Data map[string]string `json:"data"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				kv[keyPath] = body.Data
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"version": 1}})
				return
			}
		case strings.HasPrefix(r.URL.Path, "/v1/secret/metadata/"):
			keyPath := strings.TrimPrefix(r.URL.Path, "/v1/secret/metadata/")
			if r.Method == http.MethodDelete {
				delete(kv, keyPath)
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
}

func TestHealthAndReady(t *testing.T) {
	h := NewHandler(HandlerConfig{Store: NewMemoryStore("pepper")})
	mux := h.Routes()

	for _, tc := range []struct {
		path string
		want string
	}{
		{"/healthz", `"runtime":"go-origin"`},
		{"/readyz", `"status":"ready"`},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status=%d want 200", tc.path, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("%s body=%s missing %s", tc.path, rec.Body.String(), tc.want)
		}
	}
}

func TestAuthProfileSecretsAndIntrospect(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := newTestJWKSServer(t, "kid-1", pub)
	defer jwksSrv.Close()

	vaultSrv := newTestVaultServer(t, "vault-test-token")
	defer vaultSrv.Close()

	vaultSvc, err := NewHTTPVaultService(VaultConfig{
		Address: vaultSrv.URL,
		Token:   "vault-test-token",
	})
	if err != nil {
		t.Fatal(err)
	}

	verifier := NewVerifier(VerifierConfig{
		JWKSURL:       jwksSrv.URL,
		InternalToken: "internal-secret-123",
	})
	h := NewHandler(HandlerConfig{
		Verifier: verifier,
		Store:    NewMemoryStore("test-pepper"),
		Vault:    vaultSvc,
	})
	mux := h.Routes()

	// 1. Missing bearer token -> 401
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/xworkmate/profile", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// 2. Valid JWT
	jwtToken := signTestJWT(t, priv, "kid-1", Claims{
		UserID: "user-123",
		Email:  "alice@example.com",
		Roles:  []string{"admin"},
		Exp:    time.Now().Add(time.Hour).Unix(),
	})

	// 3. Reject forbidden plaintext token fields on PUT /api/auth/xworkmate/profile
	for _, field := range []string{"bridge_auth_token", "bridgeAuthToken", "gatewayToken", "vaultToken", "apisixToken"} {
		body := `{"profile":{"BRIDGE_SERVER_URL":"https://bridge.svc.plus","` + field + `":"secret"}}`
		req := httptest.NewRequest(http.MethodPut, "/api/auth/xworkmate/profile", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+jwtToken)
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for forbidden field %s, got %d", field, rec.Code)
		}
	}

	// 4. PUT valid profile
	putReq := httptest.NewRequest(http.MethodPut, "/api/auth/xworkmate/profile",
		bytes.NewBufferString(`{"profile":{"BRIDGE_SERVER_URL":"https://bridge.svc.plus","vaultUrl":"https://vault.svc.plus"}}`))
	putReq.Header.Set("Authorization", "Bearer "+jwtToken)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, putReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT profile failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. GET /api/auth/xworkmate/profile/sync issues credential
	syncReq := httptest.NewRequest(http.MethodGet, "/api/auth/xworkmate/profile/sync", nil)
	syncReq.Header.Set("Authorization", "Bearer "+jwtToken)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, syncReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET profile/sync failed: %d %s", rec.Code, rec.Body.String())
	}
	var syncResp struct {
		BridgeServerURL string `json:"BRIDGE_SERVER_URL"`
		BridgeAuthToken string `json:"BRIDGE_AUTH_TOKEN"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &syncResp); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(syncResp.BridgeAuthToken, "xwm_") {
		t.Fatalf("unexpected bridge auth token: %q", syncResp.BridgeAuthToken)
	}

	// 6. Introspect credential (unauthorized without internal token)
	badIntro := httptest.NewRequest(http.MethodPost, "/api/internal/bridge/credentials/introspect",
		bytes.NewBufferString(`{"token":"`+syncResp.BridgeAuthToken+`"}`))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, badIntro)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without internal token, got %d", rec.Code)
	}

	// 7. Introspect credential (authorized)
	okIntro := httptest.NewRequest(http.MethodPost, "/api/internal/bridge/credentials/introspect",
		bytes.NewBufferString(`{"token":"`+syncResp.BridgeAuthToken+`"}`))
	okIntro.Header.Set("X-Internal-Service-Token", "internal-secret-123")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, okIntro)
	if rec.Code != http.StatusOK {
		t.Fatalf("introspect failed: %d %s", rec.Code, rec.Body.String())
	}
	var introResp struct {
		Active    bool   `json:"active"`
		AccountID string `json:"accountId"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &introResp)
	if !introResp.Active || introResp.AccountID != "user-123" {
		t.Fatalf("unexpected introspect response: %+v", introResp)
	}

	// 8. PUT / GET / DELETE secret via Vault HTTP
	putSec := httptest.NewRequest(http.MethodPut, "/api/auth/xworkmate/secrets/ollama_cloud_api_key",
		bytes.NewBufferString(`{"value":"sk-ollama-123"}`))
	putSec.Header.Set("Authorization", "Bearer "+jwtToken)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, putSec)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT secret failed: %d %s", rec.Code, rec.Body.String())
	}

	getSec := httptest.NewRequest(http.MethodGet, "/api/auth/xworkmate/secrets", nil)
	getSec.Header.Set("Authorization", "Bearer "+jwtToken)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, getSec)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ollama_cloud_api_key"`) {
		t.Fatalf("GET secrets failed: %d %s", rec.Code, rec.Body.String())
	}

	delSec := httptest.NewRequest(http.MethodDelete, "/api/auth/xworkmate/secrets/ollama_cloud_api_key", nil)
	delSec.Header.Set("Authorization", "Bearer "+jwtToken)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, delSec)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE secret failed: %d %s", rec.Code, rec.Body.String())
	}
}
