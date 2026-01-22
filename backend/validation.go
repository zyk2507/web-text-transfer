package main

import (
	"errors"
	"strings"
)

func validateText(text string) error {
	if len([]byte(text)) > maxTextBytes {
		return errors.New("Text exceeds 1MB limit")
	}
	if countLines(text) > maxLines {
		return errors.New("Text exceeds 5000 line limit")
	}
	return nil
}

func countLines(text string) int {
	if text == "" {
		return 0
	}
	return strings.Count(text, "\n") + 1
}
