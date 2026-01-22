package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/emmansun/gmsm/sm2"
	"golang.org/x/crypto/hkdf"
)

func encryptPayload(gcm cipher.AEAD, plaintext []byte) ([]byte, error) {
	iv := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	data := gcm.Seal(nil, iv, plaintext, nil)
	env := encryptedEnvelope{
		Type: "enc",
		IV:   base64.StdEncoding.EncodeToString(iv),
		Data: base64.StdEncoding.EncodeToString(data),
	}
	return json.Marshal(env)
}

func decryptPayload(gcm cipher.AEAD, env encryptedEnvelope) ([]byte, error) {
	iv, err := base64.StdEncoding.DecodeString(env.IV)
	if err != nil {
		return nil, err
	}
	data, err := base64.StdEncoding.DecodeString(env.Data)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, iv, data, nil)
}

func deriveSalt(baseSalt []byte, password string) []byte {
	if password == "" {
		return baseSalt
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte(password))
	_, _ = hash.Write(baseSalt)
	return hash.Sum(nil)
}

func deriveKey(secret []byte, baseSalt []byte, password string) ([]byte, error) {
	salt := deriveSalt(baseSalt, password)
	h := hkdf.New(sha256.New, secret, salt, []byte("web-text-transfer"))
	key := make([]byte, 32)
	if _, err := io.ReadFull(h, key); err != nil {
		return nil, err
	}
	return key, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func encodeSM2PublicKeyHex(pub *ecdsa.PublicKey) string {
	uncompressed := elliptic.Marshal(sm2.P256(), pub.X, pub.Y)
	return hex.EncodeToString(uncompressed)
}

func normalizeSM2Ciphertext(ciphertext []byte) []byte {
	if len(ciphertext) == 0 {
		return ciphertext
	}
	switch ciphertext[0] {
	case 0x04, 0x02, 0x03, 0x30:
		return ciphertext
	default:
		normalized := make([]byte, len(ciphertext)+1)
		normalized[0] = 0x04
		copy(normalized[1:], ciphertext)
		return normalized
	}
}

func newClientID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("client-%d", time.Now().UnixNano())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
