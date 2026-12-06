package telegram

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const maximumSindriAssetBytes int64 = 128 << 20

var releaseVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([+-][a-zA-Z0-9.-]+)?$`)
var releaseHash = regexp.MustCompile(`^[a-f0-9]{64}$`)

type ManagedSindri struct {
	Directory   string `json:"directory"`
	ManifestURL string `json:"manifest_url"`
	PublicKey   string `json:"public_key"`
}

type releaseManifest struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Bytes   int64  `json:"bytes"`
}

type signedManifest struct {
	Manifest  json.RawMessage `json:"manifest"`
	Signature string          `json:"signature"`
}

func (m ManagedSindri) validate(binary string) error {
	if !filepath.IsAbs(m.Directory) || filepath.Clean(m.Directory) != m.Directory ||
		binary != filepath.Join(m.Directory, "sindri") {
		return errors.New("managed Sindri requires its dedicated binary path")
	}
	if !validHTTPS(m.ManifestURL) {
		return errors.New("managed Sindri manifest requires HTTPS")
	}
	key, err := base64.StdEncoding.DecodeString(m.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("managed Sindri requires a pinned Ed25519 publisher key")
	}
	return nil
}

func validHTTPS(raw string) bool {
	address, err := url.Parse(raw)
	return err == nil && address.Scheme == "https" && address.Hostname() != "" &&
		address.User == nil && address.Fragment == ""
}

func (n *Native) releaseClient() *http.Client {
	if n.releases != nil {
		return n.releases
	}
	return &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(req *http.Request, previous []*http.Request) error {
		if len(previous) >= 5 || !validHTTPS(req.URL.String()) {
			return http.ErrUseLastResponse
		}
		return nil
	}}
}

func (n *Native) downloadRelease(ctx context.Context, address string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errors.New("invalid Sindri release address")
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := n.releaseClient().Do(req)
	if err != nil {
		return nil, errors.New("Sindri release download failed")
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, errors.New("Sindri release is unavailable")
	}
	return resp, nil
}

func (n *Native) fetchSindriManifest(ctx context.Context) (releaseManifest, []byte, error) {
	settings := n.config.ManagedSindri
	resp, err := n.downloadRelease(ctx, settings.ManifestURL)
	if err != nil {
		return releaseManifest{}, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(data) > 65536 {
		return releaseManifest{}, nil, errors.New("could not read bounded Sindri release manifest")
	}
	manifest, err := settings.verify(data)
	return manifest, data, err
}

func (m ManagedSindri) verify(data []byte) (releaseManifest, error) {
	var envelope signedManifest
	if err := unmarshalExact(data, &envelope); err != nil {
		return releaseManifest{}, errors.New("invalid signed Sindri release manifest")
	}
	key, keyErr := base64.StdEncoding.DecodeString(m.PublicKey)
	sig, sigErr := base64.StdEncoding.DecodeString(envelope.Signature)
	if keyErr != nil || sigErr != nil || len(key) != ed25519.PublicKeySize ||
		!ed25519.Verify(ed25519.PublicKey(key), envelope.Manifest, sig) {
		return releaseManifest{}, errors.New("invalid Sindri release signature")
	}
	var manifest releaseManifest
	if err := unmarshalExact(envelope.Manifest, &manifest); err != nil ||
		!releaseVersion.MatchString(manifest.Version) || !validHTTPS(manifest.URL) ||
		!releaseHash.MatchString(manifest.SHA256) || manifest.Bytes <= 0 || manifest.Bytes > maximumSindriAssetBytes {
		return releaseManifest{}, errors.New("invalid Sindri release fields")
	}
	return manifest, nil
}

func unmarshalExact(data []byte, output any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(output); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	return nil
}

func (n *Native) managedAction(ctx context.Context, action string, input map[string]any) (Result, error) {
	settings := n.config.ManagedSindri
	if settings == nil {
		return Result{Failed: true, Summary: "Отдельная копия Sindri не настроена."}, nil
	}
	switch action {
	case "sindri.update-check":
		if len(input) != 0 {
			return Result{Failed: true, Summary: "Проверка версии не принимает параметры."}, nil
		}
		manifest, _, err := n.fetchSindriManifest(ctx)
		if err != nil {
			return Result{Failed: true, Summary: "Не удалось проверить выпуск Sindri. " + err.Error()}, nil
		}
		current := "ещё не установлена"
		if path, err := os.Readlink(n.config.SindriBinary); err == nil {
			current = filepath.Base(filepath.Dir(path))
		}
		return Result{Summary: fmt.Sprintf("Текущая копия: %s\nДоступная версия: %s\nSHA-256: %s", current, manifest.Version, manifest.SHA256)}, nil
	case "sindri.update-copy", "sindri.rollback-copy":
		if len(input) == 0 {
			return Result{NeedInput: "Укажите version и sha256 из проверенного релиза или сохранённой версии."}, nil
		}
		version, v := input["version"].(string)
		digest, d := input["sha256"].(string)
		if !v || !d || len(input) != 2 || !releaseVersion.MatchString(version) || !releaseHash.MatchString(digest) {
			return Result{Failed: true, Summary: "Нужны точные версия и SHA-256."}, nil
		}
		if action == "sindri.update-copy" {
			manifest, envelope, err := n.fetchSindriManifest(ctx)
			if err != nil {
				return Result{Failed: true, Summary: "Не удалось проверить выпуск Sindri. " + err.Error()}, nil
			}
			if manifest.Version != version || manifest.SHA256 != digest {
				return Result{Failed: true, Summary: "Релиз изменился. Сначала проверьте новый релиз и подтвердите новый план."}, nil
			}
			if err := n.stageSindri(ctx, manifest, envelope); err != nil {
				return Result{Failed: true, Summary: "Проверка или подготовка кандидата Sindri завершилась ошибкой."}, nil
			}
		}
		if err := n.activateSindri(ctx, version, digest); err != nil {
			return Result{}, err
		}
		return Result{Summary: "Активна проверенная копия Sindri " + version + "."}, nil
	}
	return Result{Failed: true, Summary: "Неизвестная операция обновления."}, nil
}

func (n *Native) releaseDirectory(version, digest string) (string, error) {
	dir := n.config.ManagedSindri.Directory
	resolved, err := filepath.EvalSymlinks(dir)
	info, statErr := os.Stat(dir)
	if err != nil || statErr != nil || resolved != dir || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return "", errors.New("managed Sindri directory is not protected")
	}
	return filepath.Join(dir, version+"-"+digest), nil
}

func (n *Native) stageSindri(ctx context.Context, manifest releaseManifest, envelope []byte) error {
	target, err := n.releaseDirectory(manifest.Version, manifest.SHA256)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(target); err == nil {
		return nil // activateSindri independently validates a retained release.
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(target), ".download-")
	if err != nil {
		return err
	}
	defer func() {
		// Only names created by this operation are removed during failed staging.
		_ = os.Remove(filepath.Join(stage, "sindri"))
		_ = os.Remove(filepath.Join(stage, "manifest.json"))
		_ = os.Remove(stage)
	}()
	resp, err := n.downloadRelease(ctx, manifest.URL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.ContentLength >= 0 && resp.ContentLength != manifest.Bytes {
		return errors.New("Sindri asset size changed")
	}
	binary := filepath.Join(stage, "sindri")
	file, err := os.OpenFile(binary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if err != nil {
		return err
	}
	hash := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(file, hash), io.LimitReader(resp.Body, manifest.Bytes+1))
	err = errors.Join(copyErr, file.Sync(), file.Close())
	if err != nil || size != manifest.Bytes || hex.EncodeToString(hash.Sum(nil)) != manifest.SHA256 {
		return errors.New("Sindri asset failed size or digest verification")
	}
	receipt, err := os.OpenFile(filepath.Join(stage, "manifest.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = receipt.Write(envelope)
	if err := errors.Join(err, receipt.Sync(), receipt.Close()); err != nil {
		return err
	}
	if err := syncDirectory(stage); err != nil {
		return err
	}
	if err := os.Rename(stage, target); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(target))
}

func (n *Native) activateSindri(ctx context.Context, version, digest string) error {
	releasePath, err := n.releaseDirectory(version, digest)
	if err != nil {
		return err
	}
	receipt, err := os.ReadFile(filepath.Join(releasePath, "manifest.json"))
	if err != nil || len(receipt) > 65536 {
		return errors.New("Sindri release receipt is missing")
	}
	manifest, err := n.config.ManagedSindri.verify(receipt)
	if err != nil || manifest.Version != version || manifest.SHA256 != digest {
		return errors.New("Sindri release receipt does not match the approved version")
	}
	binary := filepath.Join(releasePath, "sindri")
	file, err := os.Open(binary)
	if err != nil {
		return err
	}
	hash := sha256.New()
	count, err := io.Copy(hash, io.LimitReader(file, manifest.Bytes+1))
	closeErr := file.Close()
	if err != nil || closeErr != nil || count != manifest.Bytes || hex.EncodeToString(hash.Sum(nil)) != digest {
		return errors.New("retained Sindri executable differs from the signed release")
	}
	candidate := &Native{config: n.config}
	candidate.config.SindriBinary = binary
	check, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	result, err := candidate.sindri(check, "candidate", "meta.help", nil, nil)
	if err != nil || result.Status != "success" || !result.SuccessfulExit {
		return errors.New("candidate Sindri health check failed")
	}
	var help struct {
		Version  string            `json:"version"`
		Commands []json.RawMessage `json:"commands"`
	}
	if err := json.Unmarshal(result.Data, &help); err != nil ||
		strings.TrimPrefix(help.Version, "v") != version || len(help.Commands) == 0 {
		return errors.New("candidate Sindri version or catalog does not match the verified release")
	}
	if old, err := os.Lstat(n.config.SindriBinary); err == nil && old.Mode()&os.ModeSymlink == 0 {
		return errors.New("refusing to replace a non-managed Sindri executable")
	}
	link := filepath.Join(n.config.ManagedSindri.Directory, ".activate-"+randomID())
	if err := os.Symlink(binary, link); err != nil {
		return err
	}
	defer os.Remove(link)
	if err := os.Rename(link, n.config.SindriBinary); err != nil {
		return err
	}
	return syncDirectory(n.config.ManagedSindri.Directory)
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}
