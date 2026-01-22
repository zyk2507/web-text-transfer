package main

import (
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
)

//go:embed static static/_next
var embeddedStatic embed.FS

func main() {
	configPath := flag.String("config", "", "Path to config TOML file")
	flag.Parse()

	serverConfig = loadConfig(*configPath)

	http.HandleFunc("/ws", handleWebsocket)
	http.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	staticFS, err := fs.Sub(embeddedStatic, "static")
	if err != nil {
		log.Fatalf("failed to load embedded static files: %v", err)
	}
	http.Handle("/", newSpaHandler(staticFS))

	addr := fmt.Sprintf("%s:%d", serverConfig.BindAddress, serverConfig.WebPort)
	log.Printf("listening on %s", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		log.Fatal(err)
	}
}
