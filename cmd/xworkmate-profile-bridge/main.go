package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ai-workspace-services/xworkmate-profile-bridge/internal/bridge"
)

func main() {
	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8080"
	}

	jwksURL := strings.TrimSpace(os.Getenv("ACCOUNTS_JWKS_URL"))
	if jwksURL == "" {
		jwksURL = bridge.DefaultAccountsJWKSURL
	}

	verifier := bridge.NewVerifier(bridge.VerifierConfig{
		JWKSURL:       jwksURL,
		InternalToken: strings.TrimSpace(os.Getenv("INTERNAL_SERVICE_TOKEN")),
	})

	vaultSvc, err := bridge.NewHTTPVaultService(bridge.VaultConfig{
		Address:   strings.TrimSpace(os.Getenv("XWORKMATE_VAULT_ADDR")),
		Token:     strings.TrimSpace(os.Getenv("XWORKMATE_VAULT_TOKEN")),
		Namespace: strings.TrimSpace(os.Getenv("XWORKMATE_VAULT_NAMESPACE")),
		Mount:     strings.TrimSpace(os.Getenv("XWORKMATE_VAULT_MOUNT")),
	})
	if err != nil {
		log.Fatalf("configure xworkmate vault: %v", err)
	}

	store := bridge.NewMemoryStore(strings.TrimSpace(os.Getenv("BRIDGE_CREDENTIAL_TOKEN_PEPPER")))
	handler := bridge.NewHandler(bridge.HandlerConfig{
		Verifier: verifier,
		Store:    store,
		Vault:    vaultSvc,
	})

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           handler.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("xworkmate-profile-bridge listening on :%s (runtime=go-origin)", port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("graceful shutdown error: %v", err)
	}
}
