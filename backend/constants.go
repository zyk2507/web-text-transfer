package main

import "time"

const (
	maxTextBytes = 1_048_576
	maxLines     = 5000
	maxChannelID = 8
	maxClientID  = 128
	channelTTL   = 5 * time.Minute
)
