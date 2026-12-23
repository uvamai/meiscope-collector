package platform

import (
	"encoding/json"
	"net/http"
)

// Health is the body of the collector's own /healthz: liveness only, as the
// core's Health schema in api/collector.yaml since 0.10.1. /healthz answers
// anyone who can reach the listener, so it carries no build information;
// "meiscope-collector version" prints that on the host.
type Health struct {
	Status string `json:"status"`
}

// HealthHandler answers GET /healthz with {"status":"ok"}.
func HealthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Health{Status: "ok"})
	})
	return mux
}
