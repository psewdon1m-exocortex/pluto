//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"pluto/internal/telegram"
)

var Version = "0.1.8"

type botConfig struct {
	Host         string               `json:"host"`
	BotTokenFile string               `json:"bot_token_file"`
	Database     string               `json:"database"`
	HelperSocket string               `json:"helper_socket"`
	RemoteHelper *remoteBackend       `json:"remote_helper,omitempty"`
	Operators    []telegram.Principal `json:"operators"`
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: pluto-telegram bot|helper --config /absolute/config.json [--check], or start-bot|start-helper|--version")
	}
	if len(args) == 1 {
		switch args[0] {
		case "--version":
			fmt.Println(Version)
			return nil
		case "licenses":
			return printLicenses(false)
		case "start-bot", "start-helper":
			return startInstalled(ctx, args[0])
		}
	}
	if len(args) == 2 && args[0] == "licenses" && args[1] == "--archive" {
		return printLicenses(true)
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	config := flags.String("config", "", "protected configuration")
	check := flags.Bool("check", false, "validate configuration and paths without starting the service")
	connections := flags.Bool("check-connections", false, "also validate Telegram and the executor during a bot configuration check")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || !filepath.IsAbs(*config) {
		return errors.New("an absolute --config path is required")
	}
	switch args[0] {
	case "bot":
		return runBot(ctx, *config, *check, *connections)
	case "helper":
		if *connections {
			return errors.New("connection checks apply to the bot only")
		}
		return runHelper(ctx, *config, *check)
	default:
		return errors.New("expected bot or helper")
	}
}

func runBot(ctx context.Context, path string, check, connections bool) error {
	var config botConfig
	if err := loadConfig(path, &config); err != nil {
		return fmt.Errorf("bot config: %w", err)
	}
	if err := validateStatePath(config.Database, check); err != nil {
		return fmt.Errorf("bot state: %w", err)
	}
	content, err := loadPrivateFile(config.BotTokenFile)
	if err != nil {
		return errors.New("could not read protected bot token")
	}
	token := strings.TrimSpace(string(content))
	api, err := telegram.NewAPI(token)
	if err != nil {
		return err
	}
	executor, target, err := config.executor()
	if err != nil {
		return err
	}
	if err := telegram.CheckOperators(config.Host, config.Operators); err != nil {
		return err
	}
	if connections {
		if !check {
			return errors.New("use --check with --check-connections")
		}
		probe, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		if err := api.CheckPolling(probe); err != nil {
			return fmt.Errorf("Telegram polling preflight: %w", err)
		}
		if _, err := executor.Actions(probe); err != nil {
			return fmt.Errorf("Pluto executor preflight: %w", err)
		}
	}
	if check {
		fmt.Println("Bot configuration and local paths checked.")
		return nil
	}
	lockFD, err := lockState(config.Database)
	if err != nil {
		return fmt.Errorf("bot state: %w", err)
	}
	defer unix.Close(lockFD)
	store, err := telegram.OpenStore(ctx, config.Database)
	if err != nil {
		return err
	}
	defer store.Close()
	botID, _, _ := strings.Cut(token, ":")
	identity := sha256.Sum256([]byte(botID + "\n" + target))
	if err := store.BindEndpoint(ctx, fmt.Sprintf("%x", identity), config.RemoteHelper != nil); err != nil {
		return err
	}
	bot, err := telegram.NewBot(api, store, executor, config.Host, config.Operators)
	if err != nil {
		return err
	}
	return bot.Run(ctx, func(err error) { log.Print(err) })
}

func runHelper(ctx context.Context, path string, check bool) error {
	var config helperConfig
	if err := loadConfig(path, &config); err != nil {
		return fmt.Errorf("helper config: %w", err)
	}
	if config.PlutoUser == "" {
		config.PlutoUser = "pluto"
	}
	executor, err := telegram.NewNative(config.NativeConfig)
	if err != nil {
		return err
	}
	if config.ReceiptDatabase == "" {
		config.ReceiptDatabase = "/var/lib/pluto-telegram-helper/receipts.db"
	}
	if err := validateStatePath(config.ReceiptDatabase, check); err != nil {
		return fmt.Errorf("executor state: %w", err)
	}
	address, remoteTLS, err := config.remoteTLS()
	if err != nil {
		return err
	}
	if check {
		if err := executor.CheckInstallation(); err != nil {
			return err
		}
		fmt.Println("Executor configuration and local paths checked.")
		return nil
	}
	listener, err := socketActivation()
	if err != nil {
		return err
	}
	defer listener.Close()
	lockFD, err := lockState(config.ReceiptDatabase)
	if err != nil {
		return fmt.Errorf("executor state: %w", err)
	}
	defer unix.Close(lockFD)
	receipts, err := telegram.OpenReceipts(ctx, config.ReceiptDatabase)
	if err != nil {
		return err
	}
	defer receipts.Close()
	if err := receipts.RecoverInterrupted(ctx); err != nil {
		return err
	}
	server := &http.Server{
		Handler: telegram.HelperHandler(ctx, executor, receipts), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
	}
	defer server.Close()
	serveErrors := make(chan error, 2)
	if remoteTLS != nil {
		remote, err := net.Listen("tcp", address)
		if err != nil {
			return fmt.Errorf("remote executor listen: %w", err)
		}
		defer remote.Close()
		go func() { serveErrors <- server.Serve(tls.NewListener(remote, remoteTLS)) }()
	}
	go func() { serveErrors <- server.Serve(listener) }()
	if err := notifyReady(); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-serveErrors:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

func lockState(database string) (int, error) {
	fd, err := unix.Open(database+".lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return -1, errors.New("could not open state lock")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		return -1, errors.New("another process owns the database")
	}
	return fd, nil
}

func validateStatePath(database string, allowMissing bool) error {
	if !filepath.IsAbs(database) || filepath.Clean(database) != database || database == string(filepath.Separator) {
		return errors.New("database path must be a clean absolute filename")
	}
	info, err := os.Lstat(filepath.Dir(database))
	if errors.Is(err, os.ErrNotExist) && allowMissing {
		return nil
	}
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !ownedByProcess(info) {
		return errors.New("database requires a private directory owned by the service account")
	}
	info, err = os.Lstat(database)
	if !errors.Is(err, os.ErrNotExist) && (err != nil || !info.Mode().IsRegular() || !ownedByProcess(info)) {
		return errors.New("existing database must be a regular file owned by the service account")
	}
	return nil
}

func ownedByProcess(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func socketActivation() (net.Listener, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return nil, errors.New("helper requires one systemd-activated Unix socket")
	}
	file := os.NewFile(3, "pluto-telegram")
	defer file.Close()
	listener, err := net.FileListener(file)
	if err != nil {
		return nil, errors.New("could not open the systemd listener")
	}
	if _, ok := listener.(*net.UnixListener); !ok {
		listener.Close()
		return nil, errors.New("helper accepts a Unix socket only")
	}
	return listener, nil
}

func loadConfig(path string, dest any) error {
	content, err := loadPrivateFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(strings.NewReader(string(content)))
	dec.DisallowUnknownFields()
	if dec.Decode(dest) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid configuration file")
	}
	return nil
}

func loadPrivateFile(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("expected an absolute private file")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 65536 || !ownedByProcess(info) {
		return nil, errors.New("settings file must be private, regular, at most 64 KiB and owned by the service account")
	}
	data, err := io.ReadAll(io.LimitReader(file, 65537))
	if len(data) > 65536 {
		return nil, errors.New("settings file exceeded its limit")
	}
	return data, err
}
