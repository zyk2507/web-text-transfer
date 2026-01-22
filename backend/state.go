package main

import "sync"

var (
	channels     = make(map[string]*channel)
	channelsMu   sync.Mutex
	serverConfig Config
)
