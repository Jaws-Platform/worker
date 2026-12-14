package gpu

import (
	"crypto/subtle"
	"io"
	"net/http"

	api "github.com/Jaws-Platform/contract/gpu"
)

// Handler accepts only an authenticated Beacon wake for the enrolled project.
// The wake carries no execution details. Only a fresh claim can provide them.
func (w Runtime) Handler(token string) http.Handler {
	return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		auth := r.Header.Values("Authorization")
		if token == "" || len(auth) != 1 || subtle.ConstantTimeCompare([]byte(auth[0]), []byte("Bearer "+token)) != 1 {
			out.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
			out.WriteHeader(http.StatusBadRequest)
			return
		}
		var wake struct {
			Project string `json:"project"`
			ID      string `json:"operation_id"`
		}
		raw, err := io.ReadAll(http.MaxBytesReader(out, r.Body, 4096))
		if err != nil || api.Decode(raw, &wake) != nil || !api.Label.MatchString(wake.ID) || !api.Label.MatchString(wake.Project) || wake.Project != w.Project {
			out.WriteHeader(http.StatusForbidden)
			return
		}
		if err = w.Wake(r.Context(), wake.Project, wake.ID); err != nil {
			out.WriteHeader(http.StatusConflict)
			return
		}
		out.WriteHeader(http.StatusNoContent)
	})
}
