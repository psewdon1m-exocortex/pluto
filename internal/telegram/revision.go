package telegram

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
)

type inspectedExecutable struct {
	file   *os.File
	digest string
}

func inspectExecutable(path string) (*inspectedExecutable, error) {
	before, err := os.Stat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > maximumSindriAssetBytes {
		return nil, errors.New("executable is unavailable or outside size limits")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		file.Close()
		return nil, errors.New("executable changed while opening")
	}
	sum := sha256.New()
	n, err := io.Copy(sum, io.LimitReader(file, maximumSindriAssetBytes+1))
	after, statErr := file.Stat()
	if err != nil || statErr != nil || n != before.Size() || after.Size() != before.Size() || after.ModTime() != before.ModTime() {
		file.Close()
		return nil, errors.New("executable changed while inspecting")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		file.Close()
		return nil, err
	}
	return &inspectedExecutable{file: file, digest: hex.EncodeToString(sum.Sum(nil))}, nil
}

func withRevision(action Action, identity ...string) Action {
	action.Revision = ""
	data, _ := json.Marshal([]any{action, identity})
	sum := sha256.Sum256(data)
	action.Revision = hex.EncodeToString(sum[:])
	return action
}

func reviewRefusal(req Request, action Action) *Result {
	if !action.Review {
		return nil
	}
	if !releaseHash.MatchString(req.ReviewDigest) || !releaseHash.MatchString(req.ActionRevision) {
		return &Result{Failed: true, Summary: "Для действия нужен текущий план с подтверждением. Откройте действие в меню."}
	}
	if action.Unavailable || !releaseHash.MatchString(action.Revision) || action.Revision != req.ActionRevision {
		return &Result{Failed: true, Summary: "После подготовки плана изменилось действие или его исполнитель. Откройте действие заново и подтвердите новый план."}
	}
	return nil
}

func plutoUsesActiveDaemon(command string) bool {
	switch command {
	case "sources", "sources-add", "sources-remove", "interval", "connect", "enroll", "disconnect", "pause", "resume":
		return true
	default:
		return false
	}
}

func (n *Native) daemonVersion(ctx context.Context) string {
	status, err := n.readStatus(ctx)
	if err != nil || len(status.Version) > 96 || status.reviewVersion != status.Version {
		return ""
	}
	return status.Version
}

func (n *Native) plutoAction(route plutoRoute, binaryDigest, daemon string) Action {
	action := route.action
	if route.command == "copy-indexed" && n.config.IndexedRunsDir == "" {
		action.Unavailable = true
	}
	if route.command == "enroll" {
		action.SecretKeys = []string{"code"}
	}
	if !action.Review {
		return action
	}
	if binaryDigest == "" || plutoUsesActiveDaemon(route.command) && daemon == "" {
		action.Unavailable = true
		return action
	}
	if !plutoUsesActiveDaemon(route.command) {
		daemon = ""
	}
	identity := []string{binaryDigest, daemon, n.config.PlutoBinary, n.config.PlutoState,
		n.config.PlutoConfig, n.config.PlutoSocket, n.config.ServiceManager}
	if route.command == "copy-indexed" {
		identity = append(identity, n.config.IndexedRunsDir, n.config.ProfilesDir)
	}
	return withRevision(action, identity...)
}

func (n *Native) managedActions() []Action {
	settings := n.config.ManagedSindri
	if settings == nil {
		return nil
	}
	return []Action{
		{ID: "sindri.update-check", Description: "Проверить подписанный релиз отдельной копии.", RequiresOperator: true},
		n.managedRevision(Action{ID: "sindri.update-copy", Description: "Установить проверенную версию.", Review: true, Parameters: operatorParameters("version", "sha256")}),
		n.managedRevision(Action{ID: "sindri.rollback-copy", Description: "Включить предыдущую проверенную версию.", Review: true, Parameters: operatorParameters("version", "sha256")}),
	}
}

func (n *Native) managedRevision(action Action) Action {
	settings := n.config.ManagedSindri
	return withRevision(action, settings.Directory, settings.ManifestURL, settings.PublicKey)
}
