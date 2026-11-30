// Package gin protects the endpoints of the gin router with basic authentication
package gin

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/luraproject/lura/v3/config"
	"github.com/luraproject/lura/v3/logging"
	"github.com/luraproject/lura/v3/proxy"
	krakendgin "github.com/luraproject/lura/v3/router/gin"

	basicauth "github.com/krakend/krakend-basicauth"
)

// NewHandlerFactory wraps the next handler factory. Endpoints with basic
// authentication settings answer 401 to requests without valid credentials, adding
// the WWW-Authenticate header only when a realm is set. Endpoints that declare no
// users or no realm of their own take them from the service settings.
func NewHandlerFactory(cfg config.ServiceConfig, l logging.Logger, next krakendgin.HandlerFactory) krakendgin.HandlerFactory {
	logPrefix := fmt.Sprintf("[SERVICE: %s]", basicauth.Namespace)
	global, err := basicauth.ParseConfig(cfg.ExtraConfig, l, logPrefix)
	if err != nil && err != basicauth.ErrNoConfig {
		l.Error(logPrefix, err.Error())
	}
	return handlerFactory(global, l, next)
}

func handlerFactory(global basicauth.Config, l logging.Logger, next krakendgin.HandlerFactory) krakendgin.HandlerFactory {
	return func(cfg *config.EndpointConfig, p proxy.Proxy) gin.HandlerFunc {
		logPrefix := fmt.Sprintf("[ENDPOINT: %s %s][%s]", cfg.Method, cfg.Endpoint, basicauth.Namespace)
		ba, err := basicauth.ParseConfig(cfg.ExtraConfig, l, logPrefix)
		h := next(cfg, p)
		if err == basicauth.ErrNoConfig {
			return h
		}
		if err != nil {
			l.Error(fmt.Sprintf("%s Rejecting every request: %s", logPrefix, err))
			return func(c *gin.Context) {
				c.Status(http.StatusUnauthorized)
			}
		}

		ba = ba.WithDefaults(global)
		challenge := ba.Challenge()
		return func(c *gin.Context) {
			ok, user := ba.Check(c.Request.Header.Get("Authorization"))
			if !ok {
				l.Info(fmt.Sprintf("%s Authorization failed for user %s. URL: %s", logPrefix, user, c.Request.URL.Path))
				if challenge != "" {
					c.Header("WWW-Authenticate", challenge)
				}
				c.Status(http.StatusUnauthorized)
				return
			}
			// no Sprintf: the loggers format the arguments only when debug is enabled
			l.Debug(logPrefix, "Authorization successful. User:", user, "URL:", c.Request.URL.Path)
			h(c)
		}
	}
}
