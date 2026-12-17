package provider

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type recoveryRecord struct {
	Version         int       `json:"version"`
	OperationID     string    `json:"operation_id"`
	ProjectID       string    `json:"project_id"`
	ServiceAccount  string    `json:"service_account_id"`
	Repository      string    `json:"repository"`
	SecretName      string    `json:"secret_name"`
	SpendLimitCents int64     `json:"spend_limit_cents"`
	StartedAt       time.Time `json:"started_at"`
	KeyID           string    `json:"key_id,omitempty"`
}

var errUnresolvedIssuance = errors.New("unresolved issuance record exists")

func recoveryPath(dir, projectID, serviceAccountID, repository, secretName string) string {
	identity, _ := json.Marshal([4]string{projectID, serviceAccountID, strings.ToLower(repository), strings.ToUpper(secretName)})
	sum := sha256.Sum256(identity)
	return filepath.Join(dir, hex.EncodeToString(sum[:])+".json")
}

func reserveRecovery(dir, projectID, serviceAccountID, repository, secretName string, limit int64) (recoveryRecord, string, error) {
	path := recoveryPath(dir, projectID, serviceAccountID, repository, secretName)
	opID := make([]byte, 16)
	if _, err := rand.Read(opID); err != nil {
		return recoveryRecord{}, "", fmt.Errorf("create recovery operation id")
	}
	record := recoveryRecord{
		Version:         1,
		OperationID:     hex.EncodeToString(opID),
		ProjectID:       projectID,
		ServiceAccount:  serviceAccountID,
		Repository:      repository,
		SecretName:      secretName,
		SpendLimitCents: limit,
		StartedAt:       time.Now().UTC(),
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return recoveryRecord{}, path, errUnresolvedIssuance
		}
		return recoveryRecord{}, path, fmt.Errorf("create recovery record")
	}
	encodeErr := json.NewEncoder(file).Encode(record)
	if encodeErr == nil {
		encodeErr = file.Sync()
	}
	closeErr := file.Close()
	if encodeErr != nil || closeErr != nil {
		_ = os.Remove(path)
		return recoveryRecord{}, path, fmt.Errorf("persist recovery record")
	}
	if err := syncDirectory(dir); err != nil {
		_ = os.Remove(path)
		return recoveryRecord{}, path, fmt.Errorf("persist recovery directory entry")
	}
	return record, path, nil
}

func readRecovery(path string) (*recoveryRecord, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read recovery record")
	}
	var record recoveryRecord
	if err := json.Unmarshal(raw, &record); err != nil || record.Version != 1 || record.OperationID == "" {
		return nil, fmt.Errorf("recovery record is invalid")
	}
	return &record, nil
}

func setRecoveryKeyID(path string, record recoveryRecord, keyID string) error {
	record.KeyID = keyID
	raw, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode recovery record")
	}
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".recovery-*.tmp")
	if err != nil {
		return fmt.Errorf("update recovery record")
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return fmt.Errorf("secure recovery record")
	}
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		return fmt.Errorf("write recovery record")
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync recovery record")
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close recovery record")
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replace recovery record")
	}
	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf("persist updated recovery directory entry")
	}
	return nil
}

func clearRecovery(path, operationID string) error {
	record, err := readRecovery(path)
	if err != nil {
		return err
	}
	if record == nil {
		return nil
	}
	if record.OperationID != operationID {
		return fmt.Errorf("recovery record changed")
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove recovery record")
	}
	return nil
}

func syncDirectory(path string) error {
	// Windows does not support syncing directory handles.
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
