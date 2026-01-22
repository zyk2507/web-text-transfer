package main

import (
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/emmansun/gmsm/sm2"
	"github.com/gorilla/websocket"
	"golang.org/x/crypto/curve25519"
)

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

func handleWebsocket(w http.ResponseWriter, r *http.Request) {
	channelID := strings.TrimSpace(r.URL.Query().Get("channel"))
	if channelID == "" {
		http.Error(w, "missing channel", http.StatusBadRequest)
		return
	}
	if len([]rune(channelID)) > maxChannelID {
		http.Error(w, "channel id too long", http.StatusBadRequest)
		return
	}

	clientID := strings.TrimSpace(r.URL.Query().Get("client"))
	if clientID == "" {
		clientID = newClientID()
	}
	if len(clientID) > maxClientID {
		http.Error(w, "client id too long", http.StatusBadRequest)
		return
	}

	mode, err := parseEncryptionMode(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("upgrade failed: %v", err)
		return
	}

	conn.SetReadLimit(maxTextBytes * 2)
	conn.SetReadDeadline(time.Now().Add(60 * time.Second))

	password, hasPassword := parsePassword(r)
	if hasPassword && password == "" {
		sendWsError(conn, "Password cannot be empty")
		_ = conn.Close()
		return
	}

	ch, err := getOrCreateChannel(channelID, password, hasPassword)
	if err != nil {
		sendWsError(conn, err.Error())
		_ = conn.Close()
		return
	}
	c := &client{
		conn:           conn,
		send:           make(chan []byte, 8),
		channel:        ch,
		encryptionMode: mode,
		password:       password,
		clientID:       clientID,
	}

	var serverPub string
	var serverKEM string
	if mode == "x25519" || mode == "x25519mlkem768" {
		priv := make([]byte, 32)
		if _, err := rand.Read(priv); err != nil {
			sendWsError(conn, "Failed to initialize encryption")
			_ = conn.Close()
			return
		}
		pub, err := curve25519.X25519(priv, curve25519.Basepoint)
		if err != nil {
			sendWsError(conn, "Failed to initialize encryption")
			_ = conn.Close()
			return
		}
		c.x25519Priv = priv
		serverPub = base64.StdEncoding.EncodeToString(pub)
	}
	if mode == "sm2" {
		priv, err := sm2.GenerateKey(rand.Reader)
		if err != nil {
			sendWsError(conn, "Failed to initialize encryption")
			_ = conn.Close()
			return
		}
		c.sm2Priv = priv
		serverPub = encodeSM2PublicKeyHex(&priv.PublicKey)
	}
	if mode == "mlkem768" || mode == "x25519mlkem768" {
		priv, err := mlkem.GenerateKey768()
		if err != nil {
			sendWsError(conn, "Failed to initialize encryption")
			_ = conn.Close()
			return
		}
		c.mlkemPriv = priv
		serverKEM = base64.StdEncoding.EncodeToString(priv.EncapsulationKey().Bytes())
	}

	conn.SetPongHandler(func(appData string) error {
		conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		if appData == "" {
			return nil
		}
		sentAt, err := strconv.ParseInt(appData, 10, 64)
		if err != nil {
			return nil
		}
		rtt := time.Now().UnixMilli() - sentAt
		if rtt < 0 {
			rtt = 0
		}
		c.sendMessage(serverMessage{Type: "latency", Latency: rtt})
		return nil
	})

	if mode != "none" {
		c.sendPlain(helloMessage{Type: "hello", Mode: mode, ServerPub: serverPub, ServerKEM: serverKEM})
	} else {
		ch.addClient(c)
	}

	go c.writeLoop()
	c.readLoop()
}

func (c *client) readLoop() {
	defer func() {
		c.channel.removeClient(c)
		close(c.send)
		_ = c.conn.Close()
	}()

	for {
		_, data, err := c.conn.ReadMessage()
		if err != nil {
			return
		}

		var envelope struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(data, &envelope); err != nil {
			c.sendError("Invalid message format")
			continue
		}

		switch envelope.Type {
		case "key":
			if !c.encryptionEnabled() {
				c.sendError("Encryption not enabled")
				continue
			}
			if c.cryptoReady {
				continue
			}
			var km keyMessage
			if err := json.Unmarshal(data, &km); err != nil {
				c.sendError("Invalid key message")
				continue
			}
			if err := c.handleKey(km); err != nil {
				c.sendError(err.Error())
				return
			}
			c.sendPlain(serverMessage{Type: "ready"})
			c.channel.addClient(c)
		case "enc":
			if !c.cryptoReady {
				c.sendError("Handshake not complete")
				continue
			}
			var env encryptedEnvelope
			if err := json.Unmarshal(data, &env); err != nil {
				c.sendError("Invalid encrypted message")
				continue
			}
			plaintext, err := decryptPayload(c.gcm, env)
			if err != nil {
				c.sendError("Invalid encrypted payload")
				continue
			}
			var msg clientMessage
			if err := json.Unmarshal(plaintext, &msg); err != nil {
				c.sendError("Invalid encrypted message")
				continue
			}
			if handleClientMessage(c, msg) {
				return
			}
		case "text", "clear", "exit":
			if c.encryptionEnabled() {
				c.sendError("Encryption required")
				continue
			}
			var msg clientMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				c.sendError("Invalid message format")
				continue
			}
			if handleClientMessage(c, msg) {
				return
			}
		default:
			c.sendError("Unknown message type")
		}
	}
}

func (c *client) writeLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer func() {
		ticker.Stop()
		_ = c.conn.Close()
	}()

	for {
		select {
		case message, ok := <-c.send:
			if !ok {
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, message); err != nil {
				return
			}
		case <-ticker.C:
			ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
			if err := c.conn.WriteMessage(websocket.PingMessage, []byte(ts)); err != nil {
				return
			}
		}
	}
}

func (c *client) sendError(message string) {
	c.sendMessage(serverMessage{Type: "error", Message: message})
}

func (c *client) handleKey(km keyMessage) error {
	if km.Salt == "" {
		return errors.New("Missing key salt")
	}
	baseSalt, err := base64.StdEncoding.DecodeString(km.Salt)
	if err != nil {
		return errors.New("Invalid key salt")
	}
	var secret []byte

	switch c.encryptionMode {
	case "x25519":
		if km.ClientPub == "" {
			return errors.New("Missing client public key")
		}
		clientPub, err := base64.StdEncoding.DecodeString(km.ClientPub)
		if err != nil {
			return errors.New("Invalid client public key")
		}
		if len(clientPub) != 32 {
			return errors.New("Invalid client public key length")
		}
		shared, err := curve25519.X25519(c.x25519Priv, clientPub)
		if err != nil {
			return errors.New("Failed to derive shared key")
		}
		secret = shared
	case "x25519mlkem768":
		if km.ClientPub == "" {
			return errors.New("Missing client public key")
		}
		if km.KemCipher == "" {
			return errors.New("Missing KEM ciphertext")
		}
		clientPub, err := base64.StdEncoding.DecodeString(km.ClientPub)
		if err != nil {
			return errors.New("Invalid client public key")
		}
		if len(clientPub) != 32 {
			return errors.New("Invalid client public key length")
		}
		sharedX, err := curve25519.X25519(c.x25519Priv, clientPub)
		if err != nil {
			return errors.New("Failed to derive shared key")
		}
		ct, err := base64.StdEncoding.DecodeString(km.KemCipher)
		if err != nil {
			return errors.New("Invalid KEM ciphertext")
		}
		if c.mlkemPriv == nil {
			return errors.New("Missing KEM private key")
		}
		sharedK, err := c.mlkemPriv.Decapsulate(ct)
		if err != nil {
			return errors.New("Failed to decapsulate KEM key")
		}
		secret = append(sharedX, sharedK...)
	case "sm2":
		if km.EncryptedKey == "" {
			return errors.New("Missing encrypted key")
		}
		cipherBytes, err := hex.DecodeString(km.EncryptedKey)
		if err != nil {
			return errors.New("Invalid encrypted key")
		}
		cipherBytes = normalizeSM2Ciphertext(cipherBytes)
		decrypted, err := c.sm2Priv.Decrypt(rand.Reader, cipherBytes, sm2.NewPlainDecrypterOpts(sm2.C1C3C2))
		if err != nil {
			return errors.New("Failed to decrypt key")
		}
		keyHex := strings.TrimSpace(string(decrypted))
		secret, err = hex.DecodeString(keyHex)
		if err != nil {
			return errors.New("Invalid decrypted key")
		}
	case "mlkem768":
		if km.KemCipher == "" {
			return errors.New("Missing KEM ciphertext")
		}
		ct, err := base64.StdEncoding.DecodeString(km.KemCipher)
		if err != nil {
			return errors.New("Invalid KEM ciphertext")
		}
		if c.mlkemPriv == nil {
			return errors.New("Missing KEM private key")
		}
		sharedK, err := c.mlkemPriv.Decapsulate(ct)
		if err != nil {
			return errors.New("Failed to decapsulate KEM key")
		}
		secret = sharedK
	default:
		return errors.New("Unsupported encryption mode")
	}

	key, err := deriveKey(secret, baseSalt, c.password)
	if err != nil {
		return errors.New("Failed to derive session key")
	}
	gcm, err := newGCM(key)
	if err != nil {
		return errors.New("Failed to initialize cipher")
	}
	c.gcm = gcm
	c.cryptoReady = true
	return nil
}

func handleClientMessage(c *client, msg clientMessage) bool {
	switch msg.Type {
	case "text":
		if err := validateText(msg.Text); err != nil {
			c.sendError(err.Error())
			return false
		}
		c.channel.mu.Lock()
		c.channel.text = msg.Text
		c.channel.mu.Unlock()

		c.channel.broadcast(serverMessage{Type: "state", Text: msg.Text})
	case "clear":
		c.channel.mu.Lock()
		c.channel.text = ""
		c.channel.mu.Unlock()

		c.channel.broadcast(serverMessage{Type: "state", Text: ""})
	case "exit":
		c.exitClear = true
		return true
	default:
		c.sendError("Unknown message type")
	}
	return false
}

func (c *client) encryptionEnabled() bool {
	return c.encryptionMode != "none"
}

func (c *client) sendPlain(msg interface{}) {
	payload, _ := json.Marshal(msg)
	c.enqueue(payload)
}

func (c *client) sendMessage(msg serverMessage) {
	if c.cryptoReady && c.gcm != nil {
		plaintext, _ := json.Marshal(msg)
		encrypted, err := encryptPayload(c.gcm, plaintext)
		if err != nil {
			return
		}
		c.enqueue(encrypted)
		return
	}
	c.sendPlain(msg)
}

func (c *client) enqueue(payload []byte) {
	select {
	case c.send <- payload:
	default:
	}
}

func sendWsError(conn *websocket.Conn, message string) {
	payload, _ := json.Marshal(serverMessage{Type: "error", Message: message})
	_ = conn.WriteMessage(websocket.TextMessage, payload)
}
