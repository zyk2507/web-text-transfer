package main

import (
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
)

type Config struct {
	BindAddress string `toml:"bind_address"`
	WebPort     int    `toml:"web_port"`
}

func defaultConfig() Config {
	return Config{
		BindAddress: "0.0.0.0",
		WebPort:     8080,
	}
}

func loadConfig(overridePath string) Config {
	cfg := defaultConfig()
	envPath := os.Getenv("CONFIG_PATH")
	paths := []string{}
	if overridePath != "" {
		paths = append(paths, overridePath)
	} else if envPath != "" {
		paths = append(paths, envPath)
	} else {
		paths = append(paths, "config.toml", filepath.Join("..", "config.toml"))
		if exePath, err := os.Executable(); err == nil {
			paths = append(paths, filepath.Join(filepath.Dir(exePath), "config.toml"))
		}
	}

	var configPath string
	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			configPath = path
			break
		}
	}

	if configPath == "" {
		if overridePath != "" {
			log.Fatalf("config not found at %s", overridePath)
		}
		log.Printf("config not found (%s), using defaults", strings.Join(paths, ", "))
		return cfg
	}

	if _, err := toml.DecodeFile(configPath, &cfg); err != nil {
		log.Fatalf("failed to load config %s: %v", configPath, err)
	}

	defaults := defaultConfig()
	if cfg.BindAddress == "" {
		cfg.BindAddress = defaults.BindAddress
	}
	if cfg.WebPort == 0 {
		cfg.WebPort = defaults.WebPort
	}
	log.Printf("config loaded from %s", configPath)
	return cfg
}
