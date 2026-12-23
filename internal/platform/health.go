package platform

import (
	"encoding/json"
	"net/http"
)

// Health is the body of the collector's own /healthz. It is not the core's
// Health schema in api/collector.yaml, which since 0.10.1 carries the status
// only.
type Health struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
}

// HealthHandler answers GET /healthz with the build information.
func HealthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Health{Status: "ok", Version: Version, Commit: Commit})
	})
	return mux
}
