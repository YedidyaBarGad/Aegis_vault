//go:build web

package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func requestWithToken(token string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	r.AddCookie(&http.Cookie{Name: jwtCookieName, Value: token})
	return r
}

func TestJWTHidesMasterPassword(t *testing.T) {
	const password = "aB1!c2D3"

	token, err := generateJWT("alice", []byte(password), "vault.json")
	if err != nil {
		t.Fatalf("generateJWT failed: %v", err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if err != nil {
		t.Fatalf("Failed to decode token payload: %v", err)
	}
	if strings.Contains(string(payload), password) {
		t.Errorf("Token payload exposes the master password: %s", payload)
	}

	claims, err := parseJWT(requestWithToken(token))
	if err != nil {
		t.Fatalf("parseJWT failed: %v", err)
	}
	if claims.VaultPW != password {
		t.Errorf("parseJWT returned wrong password: got %q, want %q", claims.VaultPW, password)
	}

	// Cookies issued before the password was encrypted must be rejected
	old, err := jwt.NewWithClaims(jwt.SigningMethodHS256, &AuthClaims{VaultPW: password}).SignedString(jwtSecretKey)
	if err != nil {
		t.Fatalf("Failed to sign token: %v", err)
	}
	if _, err := parseJWT(requestWithToken(old)); err == nil {
		t.Error("parseJWT should have rejected a token with a plaintext password, but it didn't")
	}
}
