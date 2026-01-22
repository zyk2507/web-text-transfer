package main

import (
	"bytes"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

type spaHandler struct {
	fs fs.FS
}

func newSpaHandler(fsys fs.FS) spaHandler {
	return spaHandler{
		fs: fsys,
	}
}

func (h spaHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cleanPath := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if cleanPath == "." || cleanPath == "" {
		cleanPath = "index.html"
	}

	if data, err := fs.ReadFile(h.fs, cleanPath); err == nil {
		ext := strings.ToLower(path.Ext(cleanPath))
		if ext == ".html" {
			w.Header().Set("Cache-Control", "no-store")
		} else if ext == ".js" || ext == ".css" {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		http.ServeContent(w, r, cleanPath, time.Time{}, bytes.NewReader(data))
		return
	}

	if strings.HasPrefix(cleanPath, "_next/") || path.Ext(cleanPath) != "" {
		http.NotFound(w, r)
		return
	}

	if data, err := fs.ReadFile(h.fs, "index.html"); err == nil {
		w.Header().Set("Cache-Control", "no-store")
		http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(data))
		return
	}

	http.NotFound(w, r)
}
