package gin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	basicauth "github.com/krakend/krakend-basicauth"
)

var result *httptest.ResponseRecorder

func BenchmarkHandlerFactory(b *testing.B) {
	service := fmt.Sprintf(`{%q: {"htpasswd_path": "../fixtures/htpasswd"}}`, basicauth.Namespace)
	endpoint := fmt.Sprintf(`{%q: {}}`, basicauth.Namespace)
	for _, tc := range []struct {
		name          string
		authorization string
	}{
		{name: "validPassword", authorization: validCredentials},
		{name: "noAuthorization"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			e := setupGin(b, service, endpoint)
			req := httptest.NewRequest(http.MethodGet, "/home/supu", http.NoBody)
			if tc.authorization != "" {
				req.Header.Set("Authorization", tc.authorization)
			}

			b.ReportAllocs()
			var w *httptest.ResponseRecorder
			for b.Loop() {
				w = httptest.NewRecorder()
				e.ServeHTTP(w, req)
			}
			result = w
		})
	}
}
