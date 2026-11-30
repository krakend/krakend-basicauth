package gin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/luraproject/lura/v3/config"
	"github.com/luraproject/lura/v3/logging"
	"github.com/luraproject/lura/v3/proxy"

	basicauth "github.com/krakend/krakend-basicauth"
)

const (
	// bcrypt of "yourPassword"
	hash = "$2y$05$EGKEuEwIqnOfS8tZrLvdBeMZ/xjyDyuviNwTQr8BGzcRL5gxP8zmG"

	validCredentials   = "Basic dXNlcjE6eW91clBhc3N3b3Jk"    // user1:yourPassword
	invalidCredentials = "Basic dXNlcjE6SW52YWxpZFBBc3N3b2Q" // user1:InvalidPAsswod
)

func TestNewHandlerFactory(t *testing.T) {
	users := fmt.Sprintf(`{%q: {"users": {"user1": %q}}}`, basicauth.Namespace, hash)
	usersRealm := fmt.Sprintf(`{%q: {"users": {"user1": %q}, "realm": "endpoint"}}`, basicauth.Namespace, hash)
	empty := fmt.Sprintf(`{%q: {}}`, basicauth.Namespace)
	emptyRealm := fmt.Sprintf(`{%q: {"realm": "endpoint"}}`, basicauth.Namespace)
	file := fmt.Sprintf(`{%q: {"htpasswd_path": "../fixtures/htpasswd"}}`, basicauth.Namespace)
	fileRealm := fmt.Sprintf(`{%q: {"htpasswd_path": "../fixtures/htpasswd", "realm": "global"}}`, basicauth.Namespace)

	for _, tc := range []struct {
		name          string
		service       string
		endpoint      string
		authorization string
		wantStatus    int
		wantChallenge string
	}{
		{name: "no config", service: `{}`, endpoint: `{}`, wantStatus: http.StatusOK},
		{name: "no global config for the endpoint", service: file, endpoint: `{}`, wantStatus: http.StatusOK},
		{name: "endpoint users, no credentials", service: `{}`, endpoint: users, wantStatus: http.StatusUnauthorized},
		{name: "endpoint users, invalid credentials", service: `{}`, endpoint: users, authorization: invalidCredentials, wantStatus: http.StatusUnauthorized},
		{name: "endpoint users, valid credentials", service: `{}`, endpoint: users, authorization: validCredentials, wantStatus: http.StatusOK},
		{name: "global users, no credentials", service: file, endpoint: empty, wantStatus: http.StatusUnauthorized},
		{name: "global users, invalid credentials", service: file, endpoint: empty, authorization: invalidCredentials, wantStatus: http.StatusUnauthorized},
		{name: "global users, valid credentials", service: file, endpoint: empty, authorization: validCredentials, wantStatus: http.StatusOK},
		{name: "no users at all", service: `{}`, endpoint: empty, authorization: validCredentials, wantStatus: http.StatusUnauthorized},
		{name: "global realm", service: fileRealm, endpoint: empty, wantStatus: http.StatusUnauthorized, wantChallenge: `Basic realm="global"`},
		{name: "global realm, valid credentials", service: fileRealm, endpoint: empty, authorization: validCredentials, wantStatus: http.StatusOK},
		{name: "endpoint realm", service: `{}`, endpoint: usersRealm, wantStatus: http.StatusUnauthorized, wantChallenge: `Basic realm="endpoint"`},
		{name: "endpoint realm overrides the global one", service: fileRealm, endpoint: emptyRealm, wantStatus: http.StatusUnauthorized, wantChallenge: `Basic realm="endpoint"`},
		{name: "global realm with endpoint users", service: fileRealm, endpoint: users, authorization: invalidCredentials, wantStatus: http.StatusUnauthorized, wantChallenge: `Basic realm="global"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := setupGin(t, tc.service, tc.endpoint)
			w := performRequest(e, tc.authorization)
			if w.Code != tc.wantStatus {
				t.Errorf("have status %d, want %d", w.Code, tc.wantStatus)
			}
			if have := w.Header().Get("WWW-Authenticate"); have != tc.wantChallenge {
				t.Errorf("have WWW-Authenticate %q, want %q", have, tc.wantChallenge)
			}
		})
	}
}

// An unreadable htpasswd file stops the gateway with a real logger. With a logger
// that does not exit, the endpoint must still reject every request.
func TestNewHandlerFactory_unreadableFile(t *testing.T) {
	endpoint := fmt.Sprintf(`{%q: {"htpasswd_path": "../fixtures/missing", "users": {"user1": %q}}}`, basicauth.Namespace, hash)
	e := setupGin(t, `{}`, endpoint)
	if w := performRequest(e, validCredentials); w.Code != http.StatusUnauthorized {
		t.Errorf("have status %d, want %d", w.Code, http.StatusUnauthorized)
	}
}

// noExitLogger discards everything and, unlike logging.NoOp, does not exit on Fatal
type noExitLogger struct{ logging.Logger }

func (noExitLogger) Fatal(...interface{}) {}

// An endpoint whose declared users are all invalid must not fall back to the service users
func TestNewHandlerFactory_noValidUsers(t *testing.T) {
	service := fmt.Sprintf(`{%q: {"users": {"user1": %q}}}`, basicauth.Namespace, hash)
	endpoint := fmt.Sprintf(`{%q: {"users": {"admin": 123}}}`, basicauth.Namespace)
	e := setupGin(t, service, endpoint)
	if w := performRequest(e, validCredentials); w.Code != http.StatusUnauthorized {
		t.Errorf("have status %d, want %d", w.Code, http.StatusUnauthorized)
	}
}

func setupGin(tb testing.TB, service, endpoint string) *gin.Engine {
	tb.Helper()
	serviceExtra := config.ExtraConfig{}
	if err := json.Unmarshal([]byte(service), &serviceExtra); err != nil {
		tb.Fatal(err)
	}
	endpointExtra := config.ExtraConfig{}
	if err := json.Unmarshal([]byte(endpoint), &endpointExtra); err != nil {
		tb.Fatal(err)
	}

	next := func(_ *config.EndpointConfig, _ proxy.Proxy) gin.HandlerFunc {
		return func(c *gin.Context) {
			c.Status(http.StatusOK)
		}
	}
	p := func(_ context.Context, _ *proxy.Request) (*proxy.Response, error) {
		return &proxy.Response{}, nil
	}
	hf := NewHandlerFactory(config.ServiceConfig{ExtraConfig: serviceExtra}, noExitLogger{logging.NoOp}, next)
	h := hf(&config.EndpointConfig{Method: http.MethodGet, Endpoint: "/home/:user", ExtraConfig: endpointExtra}, p)

	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.GET("/home/:user", h)
	return e
}

func performRequest(r http.Handler, authorization string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/home/supu", http.NoBody)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}
