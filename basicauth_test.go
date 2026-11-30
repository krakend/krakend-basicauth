package basicauth

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/luraproject/lura/v3/config"
	"github.com/luraproject/lura/v3/logging"
)

// every hash below is the bcrypt of "yourPassword"
const (
	hashFile   = "$2y$05$EGKEuEwIqnOfS8tZrLvdBeMZ/xjyDyuviNwTQr8BGzcRL5gxP8zmG"
	hashConfig = "$2y$05$.ZPb1xBWsXZ/BioJ2zgyZ.KwhcXYWuOLizrFEoWL2KVLYzthx2yya"
)

// noExitLogger discards everything and, unlike logging.NoOp, does not exit on Fatal
type noExitLogger struct{ logging.Logger }

func (noExitLogger) Fatal(...interface{}) {}

func parse(t *testing.T, s string) (Config, error) {
	t.Helper()
	cfg := config.ExtraConfig{}
	if err := json.Unmarshal([]byte(s), &cfg); err != nil {
		t.Fatal(err)
	}
	return ParseConfig(cfg, noExitLogger{logging.NoOp}, "")
}

func TestParseConfig(t *testing.T) {
	if _, err := parse(t, `{}`); err != ErrNoConfig {
		t.Errorf("have error %v, want %v", err, ErrNoConfig)
	}

	c, err := parse(t, fmt.Sprintf(`{%q: {}}`, Namespace))
	if err != nil {
		t.Errorf("unexpected error: %s", err)
	}
	if len(c.Users) != 0 || c.Realm != "" {
		t.Errorf("unexpected config: %+v", c)
	}

	c, err = parse(t, fmt.Sprintf(`{%q: {"users": {"user1": %q, "user2": %q}, "realm": "KrakenD"}}`, Namespace, hashFile, hashFile))
	if err != nil {
		t.Errorf("unexpected error: %s", err)
	}
	if len(c.Users) != 2 {
		t.Errorf("have %d users, want 2", len(c.Users))
	}
	if c.Realm != "KrakenD" {
		t.Errorf("have realm %q, want %q", c.Realm, "KrakenD")
	}

	// users in the config overwrite the ones in the file
	c, err = parse(t, fmt.Sprintf(`{%q: {"htpasswd_path": "./fixtures/htpasswd", "users": {"user1": %q, "user2": %q}}}`, Namespace, hashConfig, hashConfig))
	if err != nil {
		t.Errorf("unexpected error: %s", err)
	}
	if len(c.Users) != 4 {
		t.Errorf("have %d users, want 4", len(c.Users))
	}
	if c.Users["user1"] != hashConfig {
		t.Errorf("have hash %s, want %s", c.Users["user1"], hashConfig)
	}
}

func TestParseConfig_invalidUsers(t *testing.T) {
	c, err := parse(t, fmt.Sprintf(`{%q: {
		"htpasswd_path": "./fixtures/htpasswd",
		"users": {"user1": 42, "user5": {"hash": %q}, "user6": %q}
	}}`, Namespace, hashConfig, hashConfig))
	if err != nil {
		t.Errorf("unexpected error: %s", err)
	}
	for _, u := range []string{"user1", "user5"} {
		if _, ok := c.Users[u]; ok {
			t.Errorf("user %s should have been dropped", u)
		}
	}
	for _, u := range []string{"user2", "user3", "user4", "user6"} {
		if _, ok := c.Users[u]; !ok {
			t.Errorf("user %s should be present", u)
		}
	}
}

func TestParseConfig_noValidUsers(t *testing.T) {
	if _, err := parse(t, fmt.Sprintf(`{%q: {"users": {"admin": 123, "other": true}}}`, Namespace)); err != ErrNoValidUsers {
		t.Errorf("have error %v, want %v", err, ErrNoValidUsers)
	}

	// an explicitly empty list keeps falling back to the defaults, as before
	c, err := parse(t, fmt.Sprintf(`{%q: {"users": {}}}`, Namespace))
	if err != nil {
		t.Errorf("unexpected error: %s", err)
	}
	if len(c.Users) != 0 {
		t.Errorf("unexpected users: %v", c.Users)
	}
}

func TestParseConfig_unreadableFile(t *testing.T) {
	if _, err := parse(t, fmt.Sprintf(`{%q: {"htpasswd_path": "./fixtures/missing"}}`, Namespace)); err == nil {
		t.Error("expecting an error")
	}
}

func TestConfig_WithDefaults(t *testing.T) {
	global := Config{Users: map[string]string{"global": hashFile}, Realm: "global"}
	for _, tc := range []struct {
		name      string
		cfg       Config
		wantUser  string
		wantRealm string
	}{
		{name: "empty", cfg: Config{Users: map[string]string{}}, wantUser: "global", wantRealm: "global"},
		{name: "own users", cfg: Config{Users: map[string]string{"local": hashFile}}, wantUser: "local", wantRealm: "global"},
		{name: "own realm", cfg: Config{Realm: "local"}, wantUser: "global", wantRealm: "local"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.cfg.WithDefaults(global)
			if _, ok := c.Users[tc.wantUser]; !ok || len(c.Users) != 1 {
				t.Errorf("have users %v, want only %s", c.Users, tc.wantUser)
			}
			if c.Realm != tc.wantRealm {
				t.Errorf("have realm %q, want %q", c.Realm, tc.wantRealm)
			}
		})
	}
}

func TestConfig_Challenge(t *testing.T) {
	for realm, want := range map[string]string{
		"":          "",
		"KrakenD":   `Basic realm="KrakenD"`,
		`a "b" \ c`: `Basic realm="a \"b\" \\ c"`,
	} {
		if have := (Config{Realm: realm}).Challenge(); have != want {
			t.Errorf("realm %q: have %q, want %q", realm, have, want)
		}
	}
}

func TestConfig_Check(t *testing.T) {
	c := Config{Users: map[string]string{"user1": hashFile}}
	for _, tc := range []struct {
		header   string
		wantOK   bool
		wantUser string
	}{
		{header: "", wantOK: false, wantUser: ""},
		{header: "Bearer dXNlcjE6eW91clBhc3N3b3Jk", wantOK: false, wantUser: ""},
		{header: "Basic not-base64!", wantOK: false, wantUser: ""},
		{header: "Basic dXNlcjE=", wantOK: false, wantUser: "user1"},                     // user1
		{header: "Basic dXNlcjE6SW52YWxpZFBBc3N3b2Q=", wantOK: false, wantUser: "user1"}, // user1:InvalidPAsswod
		{header: "Basic dXNlcjI6eW91clBhc3N3b3Jk", wantOK: false, wantUser: "user2"},     // user2:yourPassword
		{header: "Basic dXNlcjE6eW91clBhc3N3b3Jk", wantOK: true, wantUser: "user1"},      // user1:yourPassword
		{header: "basic dXNlcjE6eW91clBhc3N3b3Jk", wantOK: true, wantUser: "user1"},
		{header: "BASIC dXNlcjE6eW91clBhc3N3b3Jk", wantOK: true, wantUser: "user1"},
		{header: "Basic   dXNlcjE6eW91clBhc3N3b3Jk", wantOK: true, wantUser: "user1"},
		{header: "Basicx dXNlcjE6eW91clBhc3N3b3Jk", wantOK: false, wantUser: ""},
	} {
		ok, user := c.Check(tc.header)
		if ok != tc.wantOK || user != tc.wantUser {
			t.Errorf("header %q: have (%v, %q), want (%v, %q)", tc.header, ok, user, tc.wantOK, tc.wantUser)
		}
	}
}
