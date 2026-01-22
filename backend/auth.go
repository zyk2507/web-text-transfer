package main

import (
	"fmt"
	"net/http"
	"strings"
)

func parsePassword(r *http.Request) (string, bool) {
	values, ok := r.URL.Query()["password"]
	if !ok {
		return "", false
	}
	if len(values) == 0 {
		return "", true
	}
	return values[0], true
}

func parseEncryptionMode(r *http.Request) (string, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("enc"))
	if raw == "" {
		raw = "x25519"
	}
	switch strings.ToLower(raw) {
	case "x25519", "sm2", "mlkem768", "x25519mlkem768", "none":
		return strings.ToLower(raw), nil
	default:
		return "", fmt.Errorf("invalid encryption mode %q (expected x25519, sm2, mlkem768, x25519mlkem768, or none)", raw)
	}
}
