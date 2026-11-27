package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultVaultTimeout = 5 * time.Second

type SecretLocator struct {
	ID         string `json:"id"`
	Provider   string `json:"provider"`
	SecretPath string `json:"secretPath"`
	SecretKey  string `json:"secretKey"`
	Target     string `json:"target"`
	Required   bool   `json:"required"`
}

func NormalizeSecretLocator(l *SecretLocator) {
	if l == nil {
		return
	}
	l.ID = strings.TrimSpace(l.ID)
	l.Provider = strings.ToLower(strings.TrimSpace(l.Provider))
	if l.Provider == "" {
		l.Provider = "vault"
	}
	l.SecretPath = strings.Trim(strings.TrimSpace(l.SecretPath), "/")
	l.SecretKey = strings.TrimSpace(l.SecretKey)
	l.Target = strings.ToLower(strings.TrimSpace(l.Target))
}

type VaultService interface {
	WriteSecret(ctx context.Context, locator SecretLocator, value string) error
	DeleteSecret(ctx context.Context, locator SecretLocator) error
	HasSecret(ctx context.Context, locator SecretLocator) (bool, error)
}

type VaultConfig struct {
	Address    string
	Token      string
	Namespace  string
	Mount      string
	Timeout    time.Duration
	HTTPClient *http.Client
}

type HTTPVaultService struct {
	baseURL   string
	token     string
	namespace string
	mount     string
	client    *http.Client
}

func NewHTTPVaultService(cfg VaultConfig) (*HTTPVaultService, error) {
	addr := strings.TrimSpace(cfg.Address)
	tok := strings.TrimSpace(cfg.Token)
	if addr == "" || tok == "" {
		return nil, nil
	}
	parsed, err := url.Parse(addr)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("invalid xworkmate vault address: %q", addr)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultVaultTimeout
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	mount := strings.Trim(strings.TrimSpace(cfg.Mount), "/")
	if mount == "" {
		mount = "secret"
	}
	return &HTTPVaultService{
		baseURL:   strings.TrimRight(parsed.String(), "/"),
		token:     tok,
		namespace: strings.TrimSpace(cfg.Namespace),
		mount:     mount,
		client:    client,
	}, nil
}

func (s *HTTPVaultService) dataURL(secretPath string) string {
	return fmt.Sprintf("%s/v1/%s/data/%s", s.baseURL, s.mount, strings.Trim(strings.TrimSpace(secretPath), "/"))
}

func (s *HTTPVaultService) metadataURL(secretPath string) string {
	return fmt.Sprintf("%s/v1/%s/metadata/%s", s.baseURL, s.mount, strings.Trim(strings.TrimSpace(secretPath), "/"))
}

func (s *HTTPVaultService) WriteSecret(ctx context.Context, locator SecretLocator, value string) error {
	NormalizeSecretLocator(&locator)
	if locator.SecretPath == "" || locator.SecretKey == "" {
		return fmt.Errorf("vault locator is incomplete")
	}
	data, err := s.readSecretMap(ctx, locator.SecretPath)
	if err != nil {
		return err
	}
	if data == nil {
		data = make(map[string]string)
	}
	data[locator.SecretKey] = value

	body, err := json.Marshal(map[string]any{"data": data})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.dataURL(locator.SecretPath), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return s.do(req, nil)
}

func (s *HTTPVaultService) DeleteSecret(ctx context.Context, locator SecretLocator) error {
	NormalizeSecretLocator(&locator)
	if locator.SecretPath == "" || locator.SecretKey == "" {
		return nil
	}
	data, err := s.readSecretMap(ctx, locator.SecretPath)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	delete(data, locator.SecretKey)
	if len(data) == 0 {
		req, err := http.NewRequestWithContext(ctx, http.MethodDelete, s.metadataURL(locator.SecretPath), nil)
		if err != nil {
			return err
		}
		return s.do(req, nil)
	}
	body, err := json.Marshal(map[string]any{"data": data})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.dataURL(locator.SecretPath), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return s.do(req, nil)
}

func (s *HTTPVaultService) HasSecret(ctx context.Context, locator SecretLocator) (bool, error) {
	NormalizeSecretLocator(&locator)
	if locator.SecretPath == "" || locator.SecretKey == "" {
		return false, nil
	}
	data, err := s.readSecretMap(ctx, locator.SecretPath)
	if err != nil {
		return false, err
	}
	_, ok := data[locator.SecretKey]
	return ok, nil
}

func (s *HTTPVaultService) readSecretMap(ctx context.Context, secretPath string) (map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.dataURL(secretPath), nil)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Data struct {
			Data map[string]string `json:"data"`
		} `json:"data"`
	}
	if err := s.do(req, &payload); err != nil {
		if strings.Contains(err.Error(), "vault status 404") {
			return map[string]string{}, nil
		}
		return nil, err
	}
	if payload.Data.Data == nil {
		return map[string]string{}, nil
	}
	return payload.Data.Data, nil
}

func (s *HTTPVaultService) do(req *http.Request, out any) error {
	req.Header.Set("X-Vault-Token", s.token)
	if s.namespace != "" {
		req.Header.Set("X-Vault-Namespace", s.namespace)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= http.StatusBadRequest {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("vault status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
