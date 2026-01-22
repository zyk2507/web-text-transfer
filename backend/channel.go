package main

import (
	"errors"
	"time"
)

func getOrCreateChannel(id string, password string, hasPassword bool) (*channel, error) {
	channelsMu.Lock()
	defer channelsMu.Unlock()
	if existing, ok := channels[id]; ok {
		if existing.password == "" {
			if hasPassword {
				return nil, errors.New("Channel is not password protected")
			}
			return existing, nil
		}
		if !hasPassword {
			return nil, errors.New("Password required")
		}
		if password != existing.password {
			return nil, errors.New("Invalid password")
		}
		return existing, nil
	}
	ch := &channel{
		id:        id,
		password:  password,
		clients:   make(map[*client]bool),
		clientIDs: make(map[string]*client),
	}
	channels[id] = ch
	return ch, nil
}

func (ch *channel) addClient(c *client) {
	ch.mu.Lock()
	if c.clientID != "" {
		if existing, ok := ch.clientIDs[c.clientID]; ok && existing != c {
			ch.mu.Unlock()
			c.sendError("Duplicate connection")
			_ = c.conn.Close()
			return
		}
		ch.clientIDs[c.clientID] = c
	}
	ch.clients[c] = true
	if ch.cleanupTimer != nil {
		ch.cleanupTimer.Stop()
		ch.cleanupTimer = nil
	}
	text := ch.text
	count := len(ch.clients)
	ch.mu.Unlock()

	c.sendMessage(serverMessage{Type: "state", Text: text})

	ch.broadcastCount(count)
}

func (ch *channel) removeClient(c *client) {
	ch.mu.Lock()
	if _, ok := ch.clients[c]; !ok {
		ch.mu.Unlock()
		return
	}
	delete(ch.clients, c)
	if c.clientID != "" {
		if existing, ok := ch.clientIDs[c.clientID]; ok && existing == c {
			delete(ch.clientIDs, c.clientID)
		}
	}
	remaining := len(ch.clients)
	if remaining == 0 {
		if c.exitClear {
			ch.text = ""
			ch.password = ""
			if ch.cleanupTimer != nil {
				ch.cleanupTimer.Stop()
				ch.cleanupTimer = nil
			}
			ch.mu.Unlock()

			channelsMu.Lock()
			if channels[ch.id] == ch {
				delete(channels, ch.id)
			}
			channelsMu.Unlock()
			return
		}
		if ch.cleanupTimer == nil {
			ch.cleanupTimer = time.AfterFunc(channelTTL, func() {
				ch.mu.Lock()
				if len(ch.clients) != 0 {
					ch.mu.Unlock()
					return
				}
				ch.mu.Unlock()

				channelsMu.Lock()
				if channels[ch.id] == ch {
					delete(channels, ch.id)
				}
				channelsMu.Unlock()
			})
		}
	}
	ch.mu.Unlock()

	ch.broadcastCount(remaining)
}

func (ch *channel) broadcast(msg serverMessage) {
	ch.mu.Lock()
	for c := range ch.clients {
		c.sendMessage(msg)
	}
	ch.mu.Unlock()
}

func (ch *channel) broadcastCount(count int) {
	ch.broadcast(serverMessage{Type: "count", Count: count})
}
