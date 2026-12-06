//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"time"

	"pluto/internal/pluto"
	"pluto/internal/telegram"
)

type tlsFiles struct {
	Certificate string `json:"certificate"`
	PrivateKey  string `json:"private_key"`
	CA          string `json:"ca"`
}

type remoteBackend struct {
	tlsFiles
	Address string `json:"address"`
}

type remoteHelper struct {
	tlsFiles
	Listen     string `json:"listen"`
	ClientName string `json:"client_name"`
}

type helperConfig struct {
	telegram.NativeConfig
	Remote *remoteHelper `json:"remote,omitempty"`
}

func (f tlsFiles) credentials() (tls.Certificate, *x509.CertPool, string, error) {
	var cert tls.Certificate
	privateKey, err := loadPrivateFile(f.PrivateKey)
	if err != nil {
		return cert, nil, "", errors.New("could not read the private TLS key")
	}
	certificate, err := os.ReadFile(f.Certificate)
	if err != nil {
		return cert, nil, "", errors.New("could not read the TLS certificate")
	}
	cert, err = tls.X509KeyPair(certificate, privateKey)
	if err != nil {
		return cert, nil, "", errors.New("invalid TLS identity")
	}
	roots := x509.NewCertPool()
	ca, err := os.ReadFile(f.CA)
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return cert, nil, "", errors.New("could not load the pinned TLS CA")
	}
	return cert, roots, fmt.Sprintf("%x", sha256.Sum256(ca)), nil
}

func (c botConfig) executor() (*telegram.LocalExecutor, string, error) {
	if c.RemoteHelper == nil {
		executor, err := telegram.NewLocalExecutor(c.HelperSocket)
		return executor, "unix:" + c.HelperSocket, err
	}
	if c.HelperSocket != "" {
		return nil, "", errors.New("configure either helper_socket or remote_helper")
	}
	address, err := telegram.PrivateEndpoint(c.RemoteHelper.Address)
	if err != nil {
		return nil, "", err
	}
	cert, roots, caIdentity, err := c.RemoteHelper.credentials()
	if err != nil {
		return nil, "", err
	}
	executor, err := telegram.NewRemoteExecutor(address, cert, roots)
	return executor, "tls:" + address + "/" + caIdentity, err
}

func (c helperConfig) remoteTLS() (string, *tls.Config, error) {
	if c.Remote == nil {
		return "", nil, nil
	}
	listen, err := telegram.PrivateEndpoint(c.Remote.Listen)
	if err != nil {
		return "", nil, err
	}
	cert, roots, _, err := c.Remote.credentials()
	if err != nil {
		return "", nil, err
	}
	remoteTLS, err := telegram.RemoteHelperTLS(cert, roots, c.Remote.ClientName)
	return listen, remoteTLS, err
}

func startInstalled(ctx context.Context, role string) error {
	if os.Geteuid() != 0 {
		return errors.New("start the installed service with sudo")
	}
	ctx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	if role == "start-bot" {
		if err := installCommand(ctx, "/usr/sbin/runuser", "-u", "pluto-telegram", "--", "/usr/local/bin/pluto-telegram", "bot", "--check", "--check-connections", "--config", "/etc/pluto-telegram/bot.json"); err != nil {
			return err
		}
		return enableAndRestart(ctx, "pluto-telegram.service")
	}
	const path = "/etc/pluto-telegram/helper.json"
	if err := runHelper(ctx, path, true); err != nil {
		return err
	}
	var config helperConfig
	if err := loadConfig(path, &config); err != nil {
		return err
	}
	if err := installCommand(ctx, "/usr/bin/systemctl", "enable", "--now", "pluto-telegram-helper.socket"); err != nil {
		return err
	}
	if config.Remote != nil {
		return enableAndRestart(ctx, "pluto-telegram-helper.service")
	}
	return nil
}

func enableAndRestart(ctx context.Context, unit string) error {
	if err := installCommand(ctx, "/usr/bin/systemctl", "restart", unit); err != nil {
		return err
	}
	return installCommand(ctx, "/usr/bin/systemctl", "enable", unit)
}

func installCommand(ctx context.Context, executable string, args ...string) error {
	command := exec.CommandContext(ctx, executable, args...)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("%s failed: %w", executable, err)
	}
	return nil
}

func printLicenses(archive bool) error {
	return pluto.WriteRuntimeLicenses(os.Stdout, archive)
}

func notifyReady() error {
	address := os.Getenv("NOTIFY_SOCKET")
	if address == "" {
		return nil
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: address, Net: "unixgram"})
	if err != nil {
		return fmt.Errorf("systemd readiness: %w", err)
	}
	defer conn.Close()
	_, err = conn.Write([]byte("READY=1"))
	return err
}
