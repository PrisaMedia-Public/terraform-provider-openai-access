package provider

import (
	"os"
	"strings"
	"testing"
)

func TestRecoveryRecordBlocksUntilMatchingStateIsRead(t *testing.T) {
	dir := t.TempDir()
	record, path, err := reserveRecovery(dir, testProjectID, testAccountID, testRepo, testSecret, 1250)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("recovery file permissions = %o, want 600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "sk-synthetic") || strings.Contains(string(raw), "api_key") {
		t.Fatalf("recovery record contains a key: %s", raw)
	}
	if _, _, err := reserveRecovery(dir, testProjectID, testAccountID, testRepo, testSecret, 1250); err == nil {
		t.Fatal("second create was not blocked")
	}
	if err := setRecoveryKeyID(path, record, "key_synthetic"); err != nil {
		t.Fatal(err)
	}
	stored, err := readRecovery(path)
	if err != nil || stored == nil || stored.KeyID != "key_synthetic" {
		t.Fatalf("read recovery record = %#v, %v", stored, err)
	}
	if err := clearRecovery(path, "wrong-operation"); err == nil {
		t.Fatal("clear with a different operation ID succeeded")
	}
	if err := clearRecovery(path, record.OperationID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("recovery record still exists, stat error = %v", err)
	}
}

func TestMalformedRecoveryRecordFailsClosed(t *testing.T) {
	dir := t.TempDir()
	path := recoveryPath(dir, testProjectID, testAccountID, testRepo, testSecret)
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := reserveRecovery(dir, testProjectID, testAccountID, testRepo, testSecret, 100); err == nil {
		t.Fatal("malformed record did not block a create")
	}
}
