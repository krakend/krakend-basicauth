package basicauth

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadHtpasswd(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		want    map[string]string
	}{
		{name: "lf", content: "user1:hash1\nuser2:hash2\n", want: map[string]string{"user1": "hash1", "user2": "hash2"}},
		{name: "crlf", content: "user1:hash1\r\nuser2:hash2\r\n", want: map[string]string{"user1": "hash1", "user2": "hash2"}},
		{name: "empty lines and spaces", content: "\n  user1 : hash1  \n\n \r\nuser2:hash2", want: map[string]string{"user1": "hash1", "user2": "hash2"}},
		{name: "empty file", content: "", want: map[string]string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			have, err := readHtpasswd(writeFile(t, tc.content))
			if err != nil {
				t.Fatalf("unexpected error: %s", err)
			}
			if len(have) != len(tc.want) {
				t.Errorf("have %v, want %v", have, tc.want)
			}
			for u, h := range tc.want {
				if have[u] != h {
					t.Errorf("user %s: have hash %q, want %q", u, have[u], h)
				}
			}
		})
	}
}

func TestReadHtpasswd_fixture(t *testing.T) {
	have, err := readHtpasswd("./fixtures/htpasswd")
	if err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	if len(have) != 4 || have["user1"] != hashFile {
		t.Errorf("unexpected users: %v", have)
	}
}

func TestReadHtpasswd_errors(t *testing.T) {
	for name, content := range map[string]string{
		"no separator":   "user1:hash1\nuser2\n",
		"two separators": "user1:hash1:extra\n",
		"duplicated":     "user1:hash1\nuser1:hash2\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := readHtpasswd(writeFile(t, content)); err == nil {
				t.Error("expecting an error")
			}
		})
	}

	if _, err := readHtpasswd(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("expecting an error for a missing file")
	}
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "htpasswd")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
