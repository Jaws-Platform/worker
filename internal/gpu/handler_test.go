package gpu

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOnlyScopedWakesReachClaims(t *testing.T) {
	handler := (Runtime{Project: "sample"}).Handler("wake")
	for _, tc := range []struct{ token, body string }{
		{"other", `{"project":"sample","operation_id":"id"}`},
		{"wake", `{"project":"other","operation_id":"id"}`},
		{"wake", `{"project":"sample","operation_id":"id","retries":1}`},
		{"wake", `{"project":"sample","operation_id":"id","operation_id":"other"}`},
		{"wake", `{"project":"sample","operation_id":"../other"}`},
	} {
		request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
		request.Header.Set("Authorization", "Bearer "+tc.token)
		request.Header.Set("Content-Type", "application/json")
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, request)
		if out.Code != http.StatusForbidden {
			t.Errorf("accepted %s, response %d", tc.body, out.Code)
		}
	}
}
