// Package basicauth checks HTTP basic authentication credentials against the bcrypt
// hashes declared in an htpasswd file and in the configuration.
package basicauth

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/luraproject/lura/v3/config"
	"github.com/luraproject/lura/v3/logging"
	"golang.org/x/crypto/bcrypt"
)

// Namespace is the key of the basic authentication settings in the extra_config
const Namespace = "auth/basic"

// ErrNoConfig is returned when the extra_config has no basic authentication settings
var ErrNoConfig = errors.New("no config found")

// ErrNoValidUsers is returned when every declared user was dropped as invalid, so the
// config must reject every request instead of taking the users from elsewhere
var ErrNoValidUsers = errors.New("every declared user is invalid")

var realmEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// Config holds the basic authentication settings
type Config struct {
	// Users maps each username to the bcrypt hash of its password
	Users map[string]string
	// Realm is sent in the WWW-Authenticate header of the 401 responses. When it is
	// empty (the default), no WWW-Authenticate header is sent.
	Realm string
}

// ParseConfig reads the basic authentication settings from the extra_config. The
// entries under "users" overwrite the users with the same name in the htpasswd file.
// An entry of "users" whose value is not a string is logged and dropped, so that
// user cannot authenticate. When that leaves no users at all, it returns
// ErrNoValidUsers, so the caller fails closed instead of falling back to other users.
func ParseConfig(cfg config.ExtraConfig, l logging.Logger, logPrefix string) (Config, error) {
	res := Config{Users: map[string]string{}}
	v, ok := cfg[Namespace].(map[string]interface{})
	if !ok {
		return res, ErrNoConfig
	}

	if path, ok := v["htpasswd_path"].(string); ok {
		users, err := readHtpasswd(path)
		if err != nil {
			l.Fatal(fmt.Sprintf("%s Cannot read htpasswd file %s: %s\n", logPrefix, path, err))
			return res, err
		}
		res.Users = users
	}

	dropped := false
	if cfgUsers, ok := v["users"].(map[string]interface{}); ok {
		for u, h := range cfgUsers {
			hash, ok := h.(string)
			if !ok {
				l.Error(fmt.Sprintf("%s The password hash of user %s is not a string, ignoring the user", logPrefix, u))
				delete(res.Users, u)
				dropped = true
				continue
			}
			res.Users[u] = hash
		}
	}

	// a realm that is not a string is ignored: the config schema rejects it
	res.Realm, _ = v["realm"].(string)

	if dropped && len(res.Users) == 0 {
		return res, ErrNoValidUsers
	}

	l.Debug(fmt.Sprintf("%s Added %d users", logPrefix, len(res.Users)))
	return res, nil
}

// WithDefaults returns a copy of the config that takes the users and the realm from
// the given defaults when it has none of its own.
func (c Config) WithDefaults(defaults Config) Config {
	if len(c.Users) == 0 {
		c.Users = defaults.Users
	}
	if c.Realm == "" {
		c.Realm = defaults.Realm
	}
	return c
}

// Challenge returns the value of the WWW-Authenticate header for the realm, or an
// empty string when the realm is empty.
func (c Config) Challenge() string {
	if c.Realm == "" {
		return ""
	}
	return `Basic realm="` + realmEscaper.Replace(c.Realm) + `"`
}

// Check validates the value of an Authorization header. It returns whether the
// credentials are valid and the username found in the header, if any. The scheme is
// matched case-insensitively (RFC 7235 §2.1).
func (c Config) Check(header string) (bool, string) {
	scheme, credentials, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return false, ""
	}
	// an invalid base64 payload decodes to garbage that matches no user
	payload, _ := base64.StdEncoding.DecodeString(strings.TrimLeft(credentials, " "))
	user, password, ok := strings.Cut(string(payload), ":")
	return ok && c.authenticate(user, password), user
}

// authenticate checks a cleartext password against the bcrypt hash of the user
func (c Config) authenticate(username, password string) bool {
	p, ok := c.Users[username]
	if !ok {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(p), []byte(password)) == nil
}
