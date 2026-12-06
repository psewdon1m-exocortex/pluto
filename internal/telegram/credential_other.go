//go:build !linux

package telegram

import (
	"errors"
	"os/exec"
	"time"
)

type nativeCredential struct{}

func lookupPlutoCredential(name string) (*nativeCredential, error) {
	if name != "" {
		return nil, errors.New("Pluto service account execution requires Linux")
	}
	return nil, nil
}

func configureCredential(_ *exec.Cmd, _ *nativeCredential) {}

func configureExecutable(_ *exec.Cmd, _ *inspectedExecutable) {}

func (n *Native) readPlutoRecord(_ string, _ any) (time.Time, error) {
	return time.Time{}, errors.New("protected Pluto records require Linux")
}

func (n *Native) readSecret(_ string) (string, error) {
	return "", errors.New("локальные файлы секретов требуют Linux")
}
