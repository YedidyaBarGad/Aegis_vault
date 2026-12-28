package storage

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/YedidyaBarGad/Aegis_vault/models"
)

func TestSaveLoadVault(t *testing.T) {
	vaultPath := "test_vault.json"
	password := []byte("testpassword")
	creds := []models.Credential{
		{
			Site:     "test.com",
			Username: "testuser",
			Password: "testpassword",
		},
	}

	// Save the vault
	if err := SaveVault(vaultPath, creds, password); err != nil {
		t.Fatalf("SaveVault failed: %v", err)
	}
	defer os.Remove(vaultPath)

	// Load the vault
	loadedCreds, err := LoadVault(vaultPath, password)
	if err != nil {
		t.Fatalf("LoadVault failed: %v", err)
	}

	// Check if the loaded credentials match the original credentials
	if !reflect.DeepEqual(creds, loadedCreds) {
		t.Error("Loaded credentials do not match original credentials")
	}

	// Test with incorrect password
	_, err = LoadVault(vaultPath, []byte("wrongpassword"))
	if err == nil {
		t.Error("LoadVault with incorrect password should have failed, but it didn't")
	}
}

func TestFileExists(t *testing.T) {
	// Test with an existing file
	filePath := "test_file.txt"
	if _, err := os.Create(filePath); err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}
	defer os.Remove(filePath)
	if !FileExists(filePath) {
		t.Error("FileExists with existing file should have returned true, but it didn't")
	}

	// Test with a non-existent file
	if FileExists("nonexistent_file.txt") {
		t.Error("FileExists with non-existent file should have returned false, but it didn't")
	}
}

func TestGetVaultPath(t *testing.T) {
	username := "testuser"
	vaultDir := "test_vaults"
	expectedPath := filepath.Join(vaultDir, "ae5deb822e_vault.json")
	if path := GetVaultPath(username, vaultDir); path != expectedPath {
		t.Errorf("GetVaultPath returned incorrect path: got %s, want %s", path, expectedPath)
	}
}

func TestVaultFileIsNeverOverwrittenInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	password := []byte("testpassword")
	if err := CreateVault(path, password); err != nil {
		t.Fatalf("CreateVault failed: %v", err)
	}
	if err := CreateVault(path, password); !errors.Is(err, fs.ErrExist) {
		t.Errorf("CreateVault should have refused to overwrite a vault, got: %v", err)
	}
	if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		t.Errorf("Vault should be readable by its owner only: %v, %v", info, err)
	}

	// Rewriting the file in place would lose the vault if the write fails half way
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveVault(path, []models.Credential{}, password); err != nil {
		t.Fatalf("SaveVault failed: %v", err)
	}
	if after, err := os.Stat(path); err != nil || os.SameFile(before, after) {
		t.Errorf("SaveVault should have replaced the file, but it rewrote it in place (%v)", err)
	}
}
