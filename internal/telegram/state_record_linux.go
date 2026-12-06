//go:build linux

package telegram

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func (n *Native) readPlutoRecord(name string, target any) (time.Time, error) {
	switch name {
	case "indexed-adoption.json", "indexed-activation.json", "policy-apply.json":
	default:
		tail, prefixed := strings.CutPrefix(name, "source-recovery-")
		digest, suffixed := strings.CutSuffix(tail, ".json")
		if !prefixed || !suffixed || !releaseHash.MatchString(digest) {
			return time.Time{}, errors.New("invalid Pluto record filename")
		}
	}
	owner := uint32(os.Geteuid())
	if n.plutoCredential != nil {
		owner = n.plutoCredential.uid
	}
	data, written, err := readPrivateEntry(n.config.PlutoState, name, owner, 64<<10, false)
	if err != nil {
		return time.Time{}, err
	}
	if json.Unmarshal(data, target) != nil {
		return time.Time{}, errors.New("Pluto record is unreadable")
	}
	return written, nil
}

func (n *Native) readSecret(name string) (string, error) {
	if !referenceName.MatchString(name) {
		return "", errors.New("Недопустимая ссылка на секрет.")
	}
	data, _, err := readPrivateEntry(n.config.SecretsDir, name, uint32(os.Geteuid()), 16<<10, true)
	if err != nil {
		return "", errors.New("Секрет отсутствует или не защищён.")
	}
	secret := strings.TrimRight(string(data), "\r\n")
	if secret == "" {
		return "", errors.New("Секрет пуст.")
	}
	return secret, nil
}

func readPrivateEntry(directory, name string, owner uint32, limit int64, allowReadOnly bool) ([]byte, time.Time, error) {
	rootFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, time.Time{}, err
	}
	root := os.NewFile(uintptr(rootFD), directory)
	defer root.Close()
	info, err := root.Stat()
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !ownedPrivateEntry(info, owner) {
		return nil, time.Time{}, errors.New("entry directory is not private")
	}
	recordFD, err := unix.Openat(rootFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, time.Time{}, err
	}
	file := os.NewFile(uintptr(recordFD), name)
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit || !ownedPrivateEntry(info, owner) {
		return nil, time.Time{}, errors.New("entry is not a bounded private file")
	}
	mode := info.Mode().Perm()
	if mode != 0600 && !(allowReadOnly && mode == 0400) {
		return nil, time.Time{}, errors.New("entry has unexpected permissions")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, time.Time{}, errors.New("private entry is unreadable")
	}
	return data, info.ModTime().UTC(), nil
}

func ownedPrivateEntry(info os.FileInfo, owner uint32) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != owner {
		return false
	}
	return info.IsDir() || stat.Nlink == 1
}
