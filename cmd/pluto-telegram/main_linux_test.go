//go:build linux

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pluto/internal/telegram"
)

func TestBotCheckBeforeSystemdCreatesState(t *testing.T) {
	root := t.TempDir()
	token := filepath.Join(root, "token")
	if err := os.WriteFile(token, []byte("123:SYNTHETIC_fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	conf := botConfig{
		Host: "local-check", BotTokenFile: token,
		Database: filepath.Join(root, "state", "jobs.db"), HelperSocket: filepath.Join(root, "helper.sock"),
		Operators: []telegram.Principal{{UserID: 42, ChatID: 42, Role: telegram.Admin}},
	}
	configPath := filepath.Join(root, "bot.json")
	save := func() {
		t.Helper()
		data, err := json.Marshal(conf)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(configPath, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	save()
	check := func() error {
		return run(t.Context(), []string{"bot", "--check", "--config", configPath})
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(conf.Database)); !os.IsNotExist(err) {
		t.Fatalf("configuration check created state: %v", err)
	}
	if err := run(t.Context(), []string{"bot", "--config", configPath}); err == nil ||
		!strings.Contains(err.Error(), "private directory") {
		t.Fatalf("startup accepted absent state directory: %v", err)
	}
	conf.Operators[0].ChatID = -42
	save()
	if err := check(); err == nil || !strings.Contains(err.Error(), "private chat") {
		t.Fatalf("group chat passed the configuration check: %v", err)
	}
	conf.Operators[0].ChatID = 42
	save()
	if err := os.Chmod(token, 0644); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil || !strings.Contains(err.Error(), "protected bot token") ||
		strings.Contains(err.Error(), "SYNTHETIC_fixture") {
		t.Fatalf("insecure token passed the configuration check or was disclosed: %v", err)
	}
}
