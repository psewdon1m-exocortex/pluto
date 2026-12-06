//go:build linux

package telegram

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// CheckInstallation verifies local permissions without starting either service
// or running Pluto, Sindri or systemctl.
func (n *Native) CheckInstallation() error {
	if n.plutoCredential == nil {
		return errors.New("a Pluto service account is required")
	}
	helperUID := uint32(os.Geteuid())
	if err := checkExecutable(n.config.PlutoBinary, helperUID, n.plutoCredential); err != nil {
		return fmt.Errorf("Pluto executable: %w", err)
	}
	if n.config.SindriBinary != "" {
		if err := checkExecutable(n.config.SindriBinary, helperUID, nil); err != nil &&
			(n.config.ManagedSindri == nil || !errors.Is(err, os.ErrNotExist) || hasConfiguredFile(n.config.SindriBinary)) {
			return fmt.Errorf("Sindri executable: %w", err)
		}
	}
	if n.config.ServiceManager != "" {
		if err := checkExecutable(n.config.ServiceManager, helperUID, nil); err != nil {
			return fmt.Errorf("service manager: %w", err)
		}
	}
	if n.config.ManagedSindri != nil {
		if err := checkOwnedPath(n.config.ManagedSindri.Directory, helperUID, true, 0700, 0022); err != nil {
			return fmt.Errorf("managed Sindri directory: %w", err)
		}
	}
	if err := checkOwnedPath(n.config.SecretsDir, helperUID, true, 0500, 0077); err != nil {
		return fmt.Errorf("secrets directory: %w", err)
	}
	if err := checkOwnedPath(n.config.ProfilesDir, helperUID, true, 0500, 0022); err != nil {
		return fmt.Errorf("profiles directory: %w", err)
	}
	for path := n.config.ProfilesDir; ; path = filepath.Dir(path) {
		info, err := os.Stat(path)
		if err != nil || !canTraverse(info, n.plutoCredential) {
			return fmt.Errorf("Pluto service account cannot access profiles through %s", path)
		}
		if path == filepath.Dir(path) {
			break
		}
	}
	if err := checkOwnedPath(filepath.Dir(n.config.PlutoConfig), n.plutoCredential.uid, true, 0700, 0077); err != nil {
		return fmt.Errorf("Pluto configuration directory: %w", err)
	}
	if err := checkOwnedPath(n.config.PlutoConfig, n.plutoCredential.uid, false, 0400, 0177); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("Pluto configuration: %w", err)
	}
	if err := checkOwnedPath(n.config.PlutoState, n.plutoCredential.uid, true, 0700, 0077); err != nil {
		return fmt.Errorf("Pluto state directory: %w", err)
	}
	if n.config.IndexedRunsDir != "" {
		if err := checkOwnedPath(n.config.IndexedRunsDir, n.plutoCredential.uid, true, 0700, 0077); err != nil {
			return fmt.Errorf("isolated indexed-run directory: %w", err)
		}
		if err := n.checkIndexedStateRoot(); err != nil {
			return err
		}
	}
	return nil
}

func hasConfiguredFile(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, os.ErrNotExist)
}

func checkOwnedPath(path string, uid uint32, directory bool, required, denied os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uid || info.Mode().Perm()&denied != 0 || info.Mode().Perm()&required != required ||
		(directory && !info.IsDir()) || (!directory && !info.Mode().IsRegular()) {
		return errors.New("wrong type, owner or permissions")
	}
	return nil
}

func checkExecutable(path string, uid uint32, target *nativeCredential) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uid || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0100 == 0 ||
		(target != nil && !canTraverse(info, target)) {
		return errors.New("requires a protected executable accessible to the service account")
	}
	return nil
}

func canTraverse(info os.FileInfo, target *nativeCredential) bool {
	id, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if id.Uid == target.uid {
		return info.Mode().Perm()&0100 != 0
	}
	if id.Gid == target.gid {
		return info.Mode().Perm()&0010 != 0
	}
	return info.Mode().Perm()&0001 != 0
}
