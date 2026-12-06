//go:build linux

package telegram

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
)

type nativeCredential struct {
	uid uint32
	gid uint32
}

func lookupPlutoCredential(name string) (*nativeCredential, error) {
	if name == "" {
		return nil, nil
	}
	account, err := user.Lookup(name)
	if err != nil {
		return nil, err
	}
	uid, uidErr := strconv.ParseUint(account.Uid, 10, 32)
	gid, gidErr := strconv.ParseUint(account.Gid, 10, 32)
	if uidErr != nil || gidErr != nil || uid == 0 || gid == 0 {
		return nil, errors.New("Pluto service account must be unprivileged")
	}
	return &nativeCredential{uid: uint32(uid), gid: uint32(gid)}, nil
}

func configureCredential(command *exec.Cmd, target *nativeCredential) {
	if target != nil {
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: target.uid, Gid: target.gid}}
	}
}

func configureExecutable(command *exec.Cmd, image *inspectedExecutable) {
	if image != nil {
		command.Path = "/proc/self/fd/3"
		command.ExtraFiles = []*os.File{image.file}
	}
}
