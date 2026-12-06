package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func pathsOverlap(left, right string) bool {
	contains := func(base, path string) bool {
		rel, err := filepath.Rel(base, path)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	return contains(left, right) || contains(right, left)
}

func (n *Native) checkIndexedStateRoot() error {
	root := n.config.IndexedRunsDir
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || root == "" || root != resolved {
		return errors.New("Каталог изолированных запусков должен существовать отдельно и без ссылок.")
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return errors.New("Каталогу изолированных запусков нужен режим 0700.")
	}
	for _, live := range []string{n.config.PlutoState, n.config.PlutoConfig, n.config.ProfilesDir} {
		canonical, err := filepath.EvalSymlinks(live)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || pathsOverlap(root, canonical) {
			return errors.New("Каталог запусков пересекается с обычной конфигурацией или состоянием Pluto.")
		}
		if main, err := os.Stat(canonical); err != nil || os.SameFile(info, main) {
			return errors.New("Каталог запусков совпадает с обычным состоянием или профилями Pluto.")
		}
	}
	return nil
}

func (n *Native) runIndexedProfile(ctx context.Context, plan bool, values map[string]any, binary *inspectedExecutable) (Result, error) {
	ref, ok := values["profile_ref"].(string)
	if !ok || !referenceName.MatchString(ref) {
		return Result{Failed: true, Summary: "Укажите имя подготовленного изолированного профиля."}, nil
	}
	if err := n.checkIndexedStateRoot(); err != nil {
		return Result{Failed: true, Summary: err.Error()}, nil
	}
	state := filepath.Join(n.config.IndexedRunsDir, ref)
	if info, err := os.Lstat(state); err == nil {
		live, _ := os.Stat(n.config.PlutoState)
		if !info.IsDir() || info.Mode().Perm() != 0700 || live != nil && os.SameFile(live, info) {
			return Result{Failed: true, Summary: "Профилю нужен отдельный каталог состояния с режимом 0700."}, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return Result{Failed: true, Summary: "Состояние изолированного профиля недоступно."}, nil
	}
	args := []string{"copy-indexed", "--config", filepath.Join(n.config.ProfilesDir, ref), "--state", state}
	schema := "pluto.copy-indexed-result/v1"
	if plan {
		args = append(args, "--plan-only")
		schema = "pluto.copy-indexed-plan/v1"
	} else {
		digest, ok := values["profile_sha256"].(string)
		if !ok || !releaseHash.MatchString(digest) {
			return Result{Failed: true, Summary: "Укажите точный SHA-256 из плана изолированного копирования."}, nil
		}
		args = append(args, "--expected-profile-sha256", digest)
	}
	out, err := runInspectedCommand(ctx, n.config.PlutoBinary, args, nil, n.plutoCredential, binary)
	var status struct {
		Schema string `json:"schema"`
		OK     *bool  `json:"ok"`
	}
	if json.Unmarshal(out, &status) != nil || status.Schema != schema || status.OK == nil {
		return Result{}, errors.New("missing structured isolated Pluto result")
	}
	var exited *exec.ExitError
	if err != nil && (!errors.As(err, &exited) || !exited.Exited() || *status.OK) {
		return Result{}, err
	}
	return Result{Summary: printable(out, nil), Failed: !*status.OK}, nil
}
