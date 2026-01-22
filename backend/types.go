package main

import (
	"crypto/cipher"
	"crypto/mlkem"
	"sync"
	"time"

	"github.com/emmansun/gmsm/sm2"
	"github.com/gorilla/websocket"
)

type clientMessage struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

type serverMessage struct {
	Type    string `json:"type"`
	Text    string `json:"text,omitempty"`
	Message string `json:"message,omitempty"`
	Latency int64  `json:"ms,omitempty"`
	Count   int    `json:"count,omitempty"`
}

type encryptedEnvelope struct {
	Type string `json:"type"`
	IV   string `json:"iv"`
	Data string `json:"data"`
}

type helloMessage struct {
	Type      string `json:"type"`
	Mode      string `json:"mode"`
	ServerPub string `json:"server_pub,omitempty"`
	ServerKEM string `json:"server_kem,omitempty"`
}

type keyMessage struct {
	Type         string `json:"type"`
	ClientPub    string `json:"client_pub,omitempty"`
	Salt         string `json:"salt,omitempty"`
	EncryptedKey string `json:"encrypted_key,omitempty"`
	KemCipher    string `json:"kem_ct,omitempty"`
}

type client struct {
	conn           *websocket.Conn
	send           chan []byte
	channel        *channel
	encryptionMode string
	password       string
	clientID       string
	x25519Priv     []byte
	sm2Priv        *sm2.PrivateKey
	mlkemPriv      *mlkem.DecapsulationKey768
	gcm            cipher.AEAD
	cryptoReady    bool
	exitClear      bool
}

type channel struct {
	id           string
	text         string
	password     string
	clients      map[*client]bool
	clientIDs    map[string]*client
	cleanupTimer *time.Timer
	mu           sync.Mutex
}
