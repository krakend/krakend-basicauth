package basicauth

import (
	"fmt"
	"os"
	"strings"
)

// readHtpasswd parses an htpasswd file into a map of usernames and password hashes.
// Empty lines are skipped, every other line must be "user:hash", and a user cannot
// be defined twice. Spaces around the user and the hash, and the \r of CRLF line
// endings, are trimmed.
func readHtpasswd(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(b), "\n")
	users := make(map[string]string, len(lines))
	for i, line := range lines {
		line = strings.Trim(line, " \r")
		if line == "" {
			continue
		}
		user, hash, ok := strings.Cut(line, ":")
		if !ok || strings.Contains(hash, ":") {
			return nil, fmt.Errorf("invalid line %d, want user:hash", i+1)
		}
		user = strings.Trim(user, " ")
		if _, ok := users[user]; ok {
			return nil, fmt.Errorf("user %s is defined twice", user)
		}
		users[user] = strings.Trim(hash, " ")
	}
	return users, nil
}
