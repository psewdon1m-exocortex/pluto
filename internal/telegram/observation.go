package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type plutoStatus struct {
	Version     string          `json:"version"`
	Connected   *bool           `json:"connected"`
	Running     *bool           `json:"running"`
	Sources     *[]string       `json:"sources"`
	Progress    json.RawMessage `json:"progress"`
	Observation struct {
		Enabled         *bool  `json:"enabled"`
		IntervalSeconds *int   `json:"intervalSeconds"`
		NextRunAt       string `json:"nextRunAt"`
	} `json:"observation"`
	reviewVersion string
}

func (n *Native) readStatus(ctx context.Context) (plutoStatus, error) {
	var status plutoStatus
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/status", nil)
	if err != nil {
		return status, err
	}
	response, err := n.local.Do(request)
	if err != nil {
		return status, err
	}
	defer response.Body.Close()
	data, err := boundedRead(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || json.Unmarshal(data, &status) != nil {
		return status, errors.New("Pluto status is unavailable")
	}
	status.reviewVersion = response.Header.Get("X-Pluto-Review-Version")
	return status, nil
}

func (n *Native) Observe(ctx context.Context, req Request) *HostObservation {
	values, err := parseInputs(string(req.Inputs))
	if err != nil {
		return nil
	}
	switch req.Action {
	case "pluto.service-start", "pluto.service-stop":
		if n.config.ServiceManager == "" {
			return nil
		}
		data, err := commandOutput(ctx, n.config.ServiceManager,
			[]string{"show", "--property=ActiveState", "--value", "pluto.service"}, nil)
		if err != nil {
			return nil
		}
		switch strings.TrimSpace(string(data)) {
		case "active":
			return observed("Служба Pluto активна.", req.Action == "pluto.service-start")
		case "inactive":
			return observed("Служба Pluto остановлена.", req.Action == "pluto.service-stop")
		case "failed":
			return observed("Служба Pluto находится в состоянии failed.", false)
		default:
			return nil
		}
	case "sindri.update-copy", "sindri.rollback-copy", "sindri.meta.update":
		return n.observeSindriCopy(values)
	case "pluto.adopt", "pluto.policy-apply", "pluto.namespace-apply", "pluto.source-recover-apply":
		return n.observeMaintenancePlan(req.Action, values)
	case "pluto.interval", "pluto.pause", "pluto.resume", "pluto.disconnect",
		"pluto.sources", "pluto.sources-add", "pluto.sources-remove":
		status, err := n.readStatus(ctx)
		if err != nil {
			return nil
		}
		return status.observe(req.Action, values)
	default:
		return nil
	}
}

func observed(current string, matches bool) *HostObservation {
	return &HostObservation{At: time.Now().UTC(), Current: current, Matches: matches}
}

func (status plutoStatus) observe(action string, values map[string]any) *HostObservation {
	switch action {
	case "pluto.interval":
		wanted, ok := values["intervalSeconds"].(json.Number)
		if !ok || status.Observation.IntervalSeconds == nil {
			return nil
		}
		seconds, err := wanted.Int64()
		if err != nil {
			return nil
		}
		actual := *status.Observation.IntervalSeconds
		return observed(fmt.Sprintf("Интервал Pluto сейчас %d с, в плане %d с.", actual, seconds), int64(actual) == seconds)
	case "pluto.pause", "pluto.resume":
		if status.Observation.Enabled == nil || status.Running == nil {
			return nil
		}
		enabled, running := *status.Observation.Enabled, *status.Running
		current := "Копирование по расписанию отключено."
		if enabled {
			current = "Копирование по расписанию включено."
		}
		if running {
			current += " Текущий цикл ещё выполняется."
		}
		matches := !enabled && !running
		if action == "pluto.resume" {
			matches = enabled
		}
		return observed(current, matches)
	case "pluto.disconnect":
		if status.Connected == nil {
			return nil
		}
		if *status.Connected {
			return observed("Регистрация Pluto в Saturn активна.", false)
		}
		return observed("Регистрация Pluto в Saturn отсутствует.", true)
	default:
		if status.Sources == nil {
			return nil
		}
		requested, ok := values["sources"].([]any)
		if !ok || len(requested) == 0 {
			return nil
		}
		return observeSources(action, *status.Sources, requested)
	}
}

func observeSources(action string, sources []string, requested []any) *HostObservation {
	wanted := make([]string, 0, len(requested))
	seen := make(map[string]bool)
	matched := 0
	for _, value := range requested {
		path, ok := value.(string)
		path = filepath.Clean(strings.TrimSpace(path))
		if !ok || !filepath.IsAbs(path) || path == string(filepath.Separator) {
			return nil
		}
		if !seen[path] {
			wanted = append(wanted, path)
			if slices.Contains(sources, path) {
				matched++
			}
		}
		seen[path] = true
	}
	matches := slices.Equal(sources, wanted)
	switch action {
	case "pluto.sources-add":
		matches = matched == len(wanted)
	case "pluto.sources-remove":
		matches = matched == 0
	}
	return observed(fmt.Sprintf("Настроено источников: %d. Из указанных в плане присутствует %d из %d.", len(sources), matched, len(wanted)), matches)
}

func (n *Native) observeSindriCopy(values map[string]any) *HostObservation {
	version, v := values["version"].(string)
	digest, d := values["sha256"].(string)
	if n.config.ManagedSindri == nil || !v || !d || !releaseVersion.MatchString(version) || !releaseHash.MatchString(digest) {
		return nil
	}
	target, err := n.releaseDirectory(version, digest)
	if err != nil {
		return nil
	}
	link, err := os.Readlink(n.config.SindriBinary)
	if err != nil {
		return nil
	}
	if link != filepath.Join(target, "sindri") {
		return observed("Активный файл выделенной копии Sindri отличается от указанного в плане.", false)
	}
	image, err := inspectExecutable(link)
	if err != nil {
		return nil
	}
	defer image.file.Close()
	if current, err := os.Readlink(n.config.SindriBinary); err != nil || current != link {
		return nil
	}
	if image.digest == digest {
		return observed("Выделенная копия Sindri соответствует версии "+version+" и SHA-256 из плана.", true)
	}
	return observed("Активный файл выделенной копии Sindri отличается от указанного в плане.", false)
}
