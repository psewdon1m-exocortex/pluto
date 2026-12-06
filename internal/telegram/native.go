package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const machineLimit = 1 << 20

type NativeConfig struct {
	ReceiptDatabase string         `json:"receipt_database,omitempty"`
	PlutoBinary     string         `json:"pluto_binary"`
	PlutoConfig     string         `json:"pluto_config"`
	PlutoState      string         `json:"pluto_state"`
	PlutoSocket     string         `json:"pluto_socket"`
	SindriBinary    string         `json:"sindri_binary"`
	SecretsDir      string         `json:"secrets_directory"`
	ProfilesDir     string         `json:"profiles_directory"`
	IndexedRunsDir  string         `json:"indexed_runs_directory,omitempty"`
	ManagedSindri   *ManagedSindri `json:"managed_sindri,omitempty"`
	ServiceManager  string         `json:"service_manager,omitempty"`
	PlutoUser       string         `json:"pluto_user,omitempty"`
}

type Native struct {
	config          NativeConfig
	local           *http.Client
	releases        *http.Client
	plutoCredential *nativeCredential
}

type plutoRoute struct {
	action  Action
	command string
	keys    []string
}

func route(id, description, command string, operator, review bool, keys ...string) plutoRoute {
	return plutoRoute{Action{ID: "pluto." + id, Description: description, Review: review, RequiresOperator: operator, Parameters: operatorParameters(keys...)}, command, keys}
}

var plutoRoutes = []plutoRoute{
	route("service-stop", "Остановить службу копирования перед обслуживанием.", "service-stop", true, true),
	route("service-start", "Запустить службу копирования после обслуживания.", "service-start", true, true),
	route("update-check", "Проверить доступное подписанное обновление Pluto.", "update-check", true, false),
	route("status", "Подробное состояние Pluto в JSON.", "status", false, false),
	route("progress", "Ход резервного копирования и оценка времени по данным Pluto.", "progress", false, false),
	route("diagnostics", "Диагностика Pluto.", "diagnostics", false, false),
	route("inspect", "Состояние индексируемого профиля.", "inspect", false, false),
	route("sources-add", "Добавить пути к источникам. Поле sources — список путей.", "sources-add", true, true, "sources"),
	route("sources-remove", "Удалить пути из списка источников. Поле sources — список путей.", "sources-remove", true, true, "sources"),
	route("sources", "Заменить список источников. Поле sources — список путей.", "sources", true, true, "sources"),
	route("interval", "Установить интервал резервного копирования. Поле intervalSeconds.", "interval", true, true, "intervalSeconds"),
	route("connect", "Подключиться к Kernel. Поля kernelURL и token со ссылкой на секрет.", "connect", true, true, "kernelURL", "token"),
	route("enroll", "Зарегистрироваться в Saturn. Поле code со ссылкой на секрет.", "enroll", true, true, "code"),
	route("disconnect", "Отключить текущую регистрацию Pluto.", "disconnect", true, true),
	route("run", "Запустить резервное копирование.", "run", true, false),
	route("pause", "Приостановить копирование и дождаться остановки.", "pause", true, true),
	route("resume", "Возобновить резервное копирование.", "resume", true, true),
	route("checkpoint", "Создать контрольную точку локального состояния.", "checkpoint", true, true),
	route("backup", "Создать резервную копию локального состояния.", "backup", true, true),
	route("copy-indexed-plan", "Показать адресат, отдельное состояние и SHA-256 профиля для одиночного цикла.", "copy-indexed", true, false, "profile_ref"),
	route("copy-indexed", "Выполнить один цикл по проверенному изолированному профилю.", "copy-indexed", true, true, "profile_ref", "profile_sha256"),
	route("migrate-plan", "Показать план миграции. Поле profile_ref.", "migrate-plan", true, false, "profile_ref"),
	route("adopt", "Применить план миграции. Поля profile_ref и plan_digest.", "adopt", true, true, "profile_ref", "plan_digest"),
	route("policy-plan", "Показать план политики. Поле profile_ref.", "policy-plan", true, false, "profile_ref"),
	route("policy-apply", "Применить план политики. Поля profile_ref и plan_digest.", "policy-apply", true, true, "profile_ref", "plan_digest"),
	route("namespace-plan", "Показать план изменения правил имён. Поле profile_ref.", "namespace-plan", true, false, "profile_ref"),
	route("namespace-apply", "Применить план правил имён. Поля profile_ref и plan_digest.", "namespace-apply", true, true, "profile_ref", "plan_digest"),
	route("source-recover-plan", "Показать план восстановления источника. Поле source_id.", "source-recover-plan", true, false, "source_id"),
	route("source-recover-apply", "Применить план восстановления источника. Поля source_id и plan_digest.", "source-recover-apply", true, true, "source_id", "plan_digest"),
	route("restore-artifact-directory", "Восстановить каталог артефактов. Поле backup_sha256.", "restore-artifact-directory", true, true, "backup_sha256"),
	route("update", "Установить проверенное обновление Pluto. Поля version и sha256 из проверки обновления.", "update", true, true, "version", "sha256"),
	route("version", "Показать версию Pluto.", "version", false, false),
	route("licenses", "Показать сведения о лицензиях Pluto.", "licenses", false, false),
}

var readOnlySindri = map[string]bool{
	"meta.help": true, "meta.version": true, "meta.history": true,
	"system.info": true, "system.doctor": true, "firewall.status": true,
	"docker.info": true, "docker.logs": true,
}

func NewNative(config NativeConfig) (*Native, error) {
	if config.ManagedSindri != nil {
		if err := config.ManagedSindri.validate(config.SindriBinary); err != nil {
			return nil, err
		}
	}
	if config.ServiceManager != "" && (!filepath.IsAbs(config.ServiceManager) || filepath.Clean(config.ServiceManager) != config.ServiceManager) {
		return nil, errors.New("service manager path must be a clean absolute path")
	}
	credential, err := lookupPlutoCredential(config.PlutoUser)
	if err != nil {
		return nil, err
	}
	for _, path := range []string{config.PlutoBinary, config.PlutoConfig, config.PlutoState, config.PlutoSocket, config.SecretsDir, config.ProfilesDir} {
		if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return nil, errors.New("native executor requires clean absolute paths")
		}
	}
	if path := config.SindriBinary; path != "" && (!filepath.IsAbs(path) || filepath.Clean(path) != path) {
		return nil, errors.New("Sindri requires a clean absolute path")
	}
	if root := config.IndexedRunsDir; root != "" && (!filepath.IsAbs(root) || filepath.Clean(root) != root ||
		pathsOverlap(root, config.PlutoConfig) || pathsOverlap(root, config.PlutoState) || pathsOverlap(root, config.ProfilesDir)) {
		return nil, errors.New("indexed runs require a separate clean absolute state directory")
	}
	local := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", config.PlutoSocket)
		},
	}}
	return &Native{config: config, local: local, plutoCredential: credential}, nil
}

func (n *Native) Actions(ctx context.Context) ([]Action, error) {
	var digest string
	if binary, err := inspectExecutable(n.config.PlutoBinary); err == nil {
		digest = binary.digest
		binary.file.Close()
	}
	status, cancelStatus := context.WithTimeout(ctx, 2*time.Second)
	daemon := n.daemonVersion(status)
	cancelStatus()
	var actions []Action
	for _, route := range plutoRoutes {
		actions = append(actions, n.plutoAction(route, digest, daemon))
	}
	actions = append(actions, n.managedActions()...)
	discover, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if binary, err := inspectExecutable(n.config.SindriBinary); err == nil {
		defer binary.file.Close()
		if catalog, err := n.sindriCatalog(discover, binary); err == nil {
			actions = append(actions, catalog...)
		}
	}
	return actions, nil
}

func (n *Native) Run(ctx context.Context, req Request) (Result, error) {
	values, parseErr := parseInputs(string(req.Inputs))
	if parseErr != nil {
		return Result{Failed: true, Summary: "Недопустимые параметры."}, nil
	}
	for _, route := range plutoRoutes {
		if route.action.ID == req.Action {
			var binary *inspectedExecutable
			var daemon string
			if route.action.Review {
				var err error
				binary, err = inspectExecutable(n.config.PlutoBinary)
				if err != nil {
					return Result{Failed: true, Summary: "Файл Pluto недоступен для сверки плана."}, nil
				}
				defer binary.file.Close()
				if plutoUsesActiveDaemon(route.command) {
					status, cancel := context.WithTimeout(ctx, 2*time.Second)
					daemon = n.daemonVersion(status)
					cancel()
				}
				if refusal := reviewRefusal(req, n.plutoAction(route, binary.digest, daemon)); refusal != nil {
					return *refusal, nil
				}
			}
			return n.runPluto(ctx, route, values, binary, daemon)
		}
	}
	for _, managed := range n.managedActions() {
		if managed.ID != req.Action {
			continue
		}
		if refusal := reviewRefusal(req, managed); refusal != nil {
			return *refusal, nil
		}
		return n.managedAction(ctx, req.Action, values)
	}
	if strings.HasPrefix(req.Action, "sindri.") {
		return n.runSindri(ctx, req, values)
	}
	return Result{Failed: true, Summary: "Неизвестное действие."}, nil
}

func (n *Native) runPluto(ctx context.Context, route plutoRoute, values map[string]any, binary *inspectedExecutable, daemon string) (Result, error) {
	for key := range values {
		if !slices.Contains(route.keys, key) {
			return Result{Failed: true, Summary: "Неизвестное поле параметров."}, nil
		}
	}
	for _, key := range route.keys {
		if _, exists := values[key]; !exists {
			return Result{NeedInput: "Нужно поле " + key, Summary: route.action.Description}, nil
		}
	}
	secrets := []string(nil)
	if route.command == "enroll" {
		secrets = []string{"code"}
	}
	parameters, redactions, err := n.resolveInputs(values, secrets)
	if err != nil {
		return Result{Failed: true, Summary: err.Error()}, nil
	}
	switch route.command {
	case "service-stop", "service-start":
		if n.config.ServiceManager == "" {
			return Result{Failed: true, Summary: "Локальное управление службой не настроено."}, nil
		}
		status, err := reportedCommand(ctx, n.config.ServiceManager, []string{strings.TrimPrefix(route.command, "service-"), "pluto.service"}, nil, nil, redactions)
		if err != nil || status.Failed {
			return status, err
		}
		return Result{Summary: "Служба Pluto перешла в запрошенное состояние."}, nil
	case "status":
		return n.plutoControl(ctx, http.MethodGet, "/status", nil, redactions, "")
	case "progress":
		status, err := n.readStatus(ctx)
		if err != nil {
			return Result{Failed: true, Summary: "Не удалось получить ход копирования через локальный сокет Pluto."}, nil
		}
		return Result{Summary: status.progressSummary()}, nil
	case "run":
		parameters["action"] = route.command
		result, err := n.plutoControl(ctx, http.MethodPost, "/control", parameters, redactions, daemon)
		if err == nil && !result.Failed {
			result.Summary = "Pluto принял запрос на запуск резервного копирования."
		}
		return result, err
	case "sources", "sources-add", "sources-remove", "interval", "connect", "enroll", "disconnect":
		parameters["action"] = route.command
		return n.plutoControl(ctx, http.MethodPost, "/control", parameters, redactions, daemon)
	case "copy-indexed":
		return n.runIndexedProfile(ctx, route.action.ID == "pluto.copy-indexed-plan", parameters, binary)
	}
	args := []string{route.command}
	if route.command != "version" && route.command != "licenses" {
		args = append(args, "--config", n.config.PlutoConfig, "--state", n.config.PlutoState)
		switch route.command {
		case "inspect", "diagnostics", "pause", "resume", "checkpoint", "backup", "migrate-plan", "adopt", "update":
			args = append(args, "--socket", n.config.PlutoSocket)
		}
	}
	for field, flag := range map[string]string{"profile_ref": "--profile", "source_id": "--source-id", "plan_digest": "--plan-digest", "backup_sha256": "--backup-sha256", "version": "--expected-version", "sha256": "--expected-sha256"} {
		if value, present := parameters[field]; present {
			text, ok := value.(string)
			if !ok || !referenceName.MatchString(text) {
				return Result{Failed: true, Summary: "Недопустимое значение поля " + field}, nil
			}
			if field == "profile_ref" {
				text = filepath.Join(n.config.ProfilesDir, text)
			}
			args = append(args, flag, text)
		}
	}
	if daemon != "" && (route.command == "pause" || route.command == "resume") {
		args = append(args, "--expected-daemon-version", daemon)
	}
	credential := n.plutoCredential
	if route.command == "update" || route.command == "update-check" {
		credential = nil
	}
	return reportedCommand(ctx, n.config.PlutoBinary, args, credential, binary, redactions)
}

func (n *Native) plutoControl(ctx context.Context, method, path string, values map[string]any, redactions []string, daemon string) (Result, error) {
	var body io.Reader
	if values != nil {
		data, err := json.Marshal(values)
		if err != nil {
			return Result{}, err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, body)
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if daemon != "" {
		req.Header.Set("X-Pluto-Expected-Version", daemon)
	}
	resp, err := n.local.Do(req)
	if err != nil {
		if method == http.MethodGet {
			return Result{Failed: true, Summary: "Локальный сокет Pluto недоступен. Не удалось получить состояние службы."}, nil
		}
		return Result{}, err
	}
	defer resp.Body.Close()
	result, err := boundedRead(resp.Body)
	if err != nil {
		return Result{}, err
	}
	return Result{Summary: printable(result, redactions), Failed: resp.StatusCode != http.StatusOK}, nil
}

func (n *Native) sindriCatalog(ctx context.Context, binary *inspectedExecutable) ([]Action, error) {
	reply, err := n.sindriWithExecutable(ctx, binary, "catalog", "meta.help", make(map[string]any), nil)
	if err != nil {
		return nil, err
	}
	var catalog struct {
		Commands []struct {
			Action      string          `json:"action"`
			Description string          `json:"description"`
			Title       string          `json:"title"`
			Group       string          `json:"group"`
			Risk        string          `json:"risk"`
			Available   *bool           `json:"available"`
			Inputs      json.RawMessage `json:"inputs"`
		} `json:"commands"`
	}
	if err := json.Unmarshal(reply.Data, &catalog); err != nil || reply.Status != "success" || !reply.SuccessfulExit || len(catalog.Commands) == 0 || len(catalog.Commands) > 1000 {
		return nil, errors.New("Sindri catalog is invalid or unavailable")
	}
	seen := make(map[string]bool)
	var actions []Action
	for _, command := range catalog.Commands {
		if !identifier.MatchString(command.Action) || len(command.Action) > 48 || seen[command.Action] {
			return nil, errors.New("Sindri returned an invalid or duplicate action identifier")
		}
		seen[command.Action] = true
		if command.Action == "meta.update" && n.config.ManagedSindri != nil {
			command.Description = "Обновить отдельную копию Sindri из проверенного релиза. Поля version и sha256."
		}
		review := !readOnlySindri[command.Action] ||
			command.Risk != "" && command.Risk != "read" && command.Risk != "read_only" && command.Risk != "readonly"
		action := Action{
			ID: "sindri." + command.Action, Title: cleanSnippet(command.Title, 80), Group: cleanSnippet(command.Group, 60),
			Description: cleanSnippet(command.Description, 650), Review: review,
			RequiresOperator: review || command.Action == "docker.logs" || command.Action == "meta.history",
			Unavailable:      (command.Available != nil && !*command.Available) || genericExecutionAction(command.Action),
		}
		action.Parameters = decodeSindriParameters(command.Inputs, false)
		action.SecretKeys = parameterSecrets(nil, action.Parameters)
		if command.Action == "meta.update" && n.config.ManagedSindri != nil {
			action.Parameters = operatorParameters("version", "sha256")
			action = n.managedRevision(action)
		}
		actions = append(actions, withRevision(action, binary.digest, action.Revision))
	}
	return actions, nil
}

func genericExecutionAction(action string) bool {
	for _, segment := range strings.Split(action, ".") {
		switch segment {
		case "unsafe", "shell", "exec", "terminal":
			return true
		}
	}
	return false
}

func (n *Native) runSindri(ctx context.Context, req Request, values map[string]any) (Result, error) {
	binary, err := inspectExecutable(n.config.SindriBinary)
	if err != nil {
		return Result{Failed: true, Summary: "Исполняемый файл Sindri недоступен."}, nil
	}
	defer binary.file.Close()
	discover, cancel := context.WithTimeout(ctx, 5*time.Second)
	catalog, err := n.sindriCatalog(discover, binary)
	cancel()
	if err != nil {
		return Result{Failed: true, Summary: "Каталог Sindri недоступен."}, nil
	}
	var selected *Action
	for _, action := range catalog {
		if action.ID == req.Action {
			selected = &action
			break
		}
	}
	if selected == nil || selected.Unavailable {
		return Result{Failed: true, Summary: "Действие недоступно в каталоге установленного Sindri."}, nil
	}
	if refusal := reviewRefusal(req, *selected); refusal != nil {
		return *refusal, nil
	}
	if req.Action == "sindri.meta.update" && n.config.ManagedSindri != nil {
		return n.managedAction(ctx, "sindri.update-copy", values)
	}
	parameters := mergeParameters(selected.Parameters, req.inputFields)
	if req.Approval == nil {
		for _, field := range parameters {
			if _, exists := values[field.Name]; field.Required && !exists {
				return Result{NeedInput: "Нужно поле " + field.Name, Summary: field.Description, InputFields: []Parameter{field}}, nil
			}
		}
	}
	inputs, redactions, err := n.resolveInputs(values, parameterSecrets(selected.SecretKeys, req.inputFields))
	if err != nil {
		return Result{Failed: true, Summary: err.Error()}, nil
	}
	if req.Approval != nil && req.Approval.ExpiresAt != nil && !time.Now().Before(*req.Approval.ExpiresAt) {
		return Result{Failed: true, Summary: "Срок плана Sindri истёк. Откройте действие заново."}, nil
	}
	reply, err := n.sindriWithExecutable(ctx, binary, req.ID, strings.TrimPrefix(req.Action, "sindri."), inputs, req.Approval)
	if err != nil {
		return Result{}, err
	}
	summary, complete := renderOutput(reply.Raw, redactions)
	switch reply.Status {
	case "approval_required":
		if !complete {
			return Result{Failed: true, Summary: "План Sindri превышает размер, который Pluto может показать целиком. Подтверждение недоступно."}, nil
		}
		approval, err := reply.approval()
		if err != nil {
			return Result{Failed: true, Summary: err.Error()}, nil
		}
		return Result{Summary: summary, Approval: approval}, nil
	case "input_required":
		fields := decodeSindriParameters(reply.Fields, true)
		if len(fields) != 0 {
			names := make([]string, 0, len(fields))
			for i := range fields {
				if j := slices.IndexFunc(parameters, func(field Parameter) bool { return field.Name == fields[i].Name }); j >= 0 {
					fields[i] = mergeParameter(parameters[j], fields[i])
				}
				fields[i].Description = redactKnown(fields[i].Description, redactions)
				names = append(names, fields[i].Name)
			}
			summary = "Sindri запросил поля " + strings.Join(names, ", ") + "."
		}
		return Result{Summary: summary, NeedInput: "Укажите запрошенные Sindri поля.", InputFields: fields}, nil
	case "success":
		if !reply.SuccessfulExit {
			return Result{Failed: true, Summary: "Sindri указал успех, но вернул ненулевой код завершения."}, nil
		}
		return Result{Summary: summary}, nil
	case "error", "failed", "failure", "rejected":
		return Result{Failed: true, Summary: summary}, nil
	default:
		return Result{}, errors.New("unrecognized Sindri result")
	}
}

type sindriReply struct {
	Fields               json.RawMessage `json:"fields"`
	RequiredFields       []string        `json:"required_fields"`
	ConfirmationPhrase   json.RawMessage `json:"confirmation_phrase"`
	HostnameConfirmation json.RawMessage `json:"hostname_confirmation"`
	Status               string          `json:"status"`
	ApprovalID           string          `json:"approval_id"`
	PlanHash             string          `json:"plan_hash"`
	ExpiresAt            json.RawMessage `json:"expires_at"`
	Data                 json.RawMessage `json:"data"`
	Raw                  []byte          `json:"-"`
	SuccessfulExit       bool            `json:"-"`
}

func (r sindriReply) approval() (*Approval, error) {
	if r.ApprovalID == "" || r.PlanHash == "" {
		return nil, errors.New("Sindri не вернул идентификатор и хеш плана.")
	}
	approval := &Approval{ID: r.ApprovalID, PlanHash: r.PlanHash, RequiredFields: r.confirmationFields()}
	if len(r.ExpiresAt) != 0 {
		var stamp string
		if json.Unmarshal(r.ExpiresAt, &stamp) != nil {
			return nil, errors.New("Sindri вернул некорректный срок действия плана.")
		}
		expires, err := time.Parse(time.RFC3339, stamp)
		if err != nil || expires.IsZero() {
			return nil, errors.New("Sindri вернул некорректный срок действия плана.")
		}
		deadline := expires.UTC()
		approval.ExpiresAt = &deadline
	}
	return approval, nil
}

func (n *Native) sindri(ctx context.Context, id, action string, inputs map[string]any, approval *Approval) (sindriReply, error) {
	return n.sindriWithExecutable(ctx, nil, id, action, inputs, approval)
}

func (n *Native) sindriWithExecutable(ctx context.Context, binary *inspectedExecutable, id, action string, inputs map[string]any, approval *Approval) (sindriReply, error) {
	request := map[string]any{
		"protocol_version": "1", "request_id": id, "action": action, "inputs": inputs,
	}
	if approval != nil {
		confirmation := map[string]string{"approval_id": approval.ID, "plan_hash": approval.PlanHash}
		if approval.ConfirmationPhrase != "" {
			confirmation["confirmation_phrase"] = approval.ConfirmationPhrase
		}
		if approval.HostnameConfirmation != "" {
			confirmation["hostname_confirmation"] = approval.HostnameConfirmation
		}
		request["approval"] = confirmation
	}
	input, err := json.Marshal(request)
	if err != nil {
		return sindriReply{}, err
	}
	output, executionErr := runInspectedCommand(ctx, n.config.SindriBinary, []string{"machine"}, input, nil, binary)
	reply, err := decodeSindri(output)
	if err != nil {
		return sindriReply{}, err
	}
	reply.SuccessfulExit = executionErr == nil
	return reply, nil
}

func (r sindriReply) confirmationFields() []string {
	fields := slices.Clone(r.RequiredFields)
	for field, raw := range map[string]json.RawMessage{"confirmation_phrase": r.ConfirmationPhrase, "hostname_confirmation": r.HostnameConfirmation} {
		if len(raw) != 0 && string(raw) != "null" && string(raw) != "false" && string(raw) != "\"\"" && !slices.Contains(fields, field) {
			fields = append(fields, field)
		}
	}
	slices.Sort(fields)
	return slices.Compact(fields)
}

func decodeSindri(output []byte) (sindriReply, error) {
	var reply sindriReply
	if json.Unmarshal(output, &reply) == nil && reply.Status != "" {
		reply.Raw = output
		return reply, nil
	}
	for line := range bytes.SplitSeq(output, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var event struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(line, &event) != nil {
			return sindriReply{}, errors.New("invalid Sindri NDJSON")
		}
		if event.Type == "result" {
			if reply.Raw != nil || json.Unmarshal(line, &reply) != nil || reply.Status == "" {
				return sindriReply{}, errors.New("ambiguous Sindri result")
			}
			reply.Raw = line
		}
	}
	if reply.Raw == nil {
		return sindriReply{}, errors.New("Sindri did not return a result")
	}
	return reply, nil
}

func commandOutput(ctx context.Context, binary string, args []string, input []byte) ([]byte, error) {
	return runCommand(ctx, binary, args, input, nil)
}

func runCommand(ctx context.Context, binary string, args []string, input []byte, credential *nativeCredential) ([]byte, error) {
	return runInspectedCommand(ctx, binary, args, input, credential, nil)
}

func runInspectedCommand(ctx context.Context, binary string, args []string, input []byte, credential *nativeCredential, image *inspectedExecutable) ([]byte, error) {
	output, _, err := captureCommand(ctx, binary, args, input, credential, image, io.Discard)
	if output.overflow {
		return nil, errors.New("native command output exceeded the limit")
	}
	return output.data.Bytes(), err
}

func captureCommand(ctx context.Context, binary string, args []string, input []byte, credential *nativeCredential, image *inspectedExecutable, stderr io.Writer) (*boundedBuffer, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	configureCredential(cmd, credential)
	configureExecutable(cmd, image)
	cmd.Stdin = bytes.NewReader(input)
	cmd.WaitDelay = 3 * time.Second
	var output boundedBuffer
	cmd.Stdout = &output
	cmd.Stderr = stderr
	err := cmd.Run()
	return &output, cmd.Process != nil, err
}

func reportedCommand(ctx context.Context, path string, args []string, credential *nativeCredential, image *inspectedExecutable, redactions []string) (Result, error) {
	var stderr boundedBuffer
	output, started, err := captureCommand(ctx, path, args, nil, credential, image, &stderr)
	if !started {
		return Result{Failed: true, Summary: "Локальная команда не запустилась. Проверьте наличие бинарника и права службы."}, nil
	}
	if err != nil {
		var exited *exec.ExitError
		if !errors.As(err, &exited) || !exited.Exited() || ctx.Err() != nil {
			return Result{}, err
		}
		summary := fmt.Sprintf("Локальная команда завершилась с кодом %d.", exited.ExitCode())
		if message := commandDiagnostic(stderr.data.String(), redactions); message != "" {
			summary += "\n" + message
		} else if output.data.Len() > 0 {
			summary += "\n" + commandDiagnostic(output.data.String(), redactions)
		}
		return Result{Failed: true, Summary: summary}, nil
	}
	summary := printable(output.data.Bytes(), redactions)
	if output.overflow {
		summary += "\n… Вывод команды превысил один МиБ."
	}
	return Result{Summary: summary}, nil
}

var diagnosticURLs = regexp.MustCompile(`(?i)\bhttps?://[^\t\r\n <>"']+`)
var diagnosticCredentials = regexp.MustCompile(`(?i)(\bbearer[\t ]+|\b(?:[a-z_]*(?:password|passwd|passphrase|token|secret|credentials?|private[-_ ]?key))["']?[\t ]*[:=][\t ]*)("(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*'|[^\s,;}]+)`)

func commandDiagnostic(output string, redactions []string) string {
	text := redactKnown(output, redactions)
	text = diagnosticURLs.ReplaceAllString(text, "[адрес скрыт]")
	text = diagnosticCredentials.ReplaceAllString(text, "$1[скрыто]")
	return strings.TrimSpace(cleanSnippet(text, 1500))
}

type boundedBuffer struct {
	data     bytes.Buffer
	overflow bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	remain := machineLimit - b.data.Len()
	if len(p) > remain {
		b.overflow = true
	}
	_, _ = b.data.Write(p[:min(len(p), remain)])
	return len(p), nil
}

func boundedRead(reader io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, machineLimit+1))
	if len(data) > machineLimit {
		return nil, errors.New("response exceeded the limit")
	}
	return data, err
}

func (n *Native) resolveInputs(values map[string]any, secrets []string) (map[string]any, []string, error) {
	if err := validateInputs(values, secrets); err != nil {
		return nil, nil, err
	}
	var redactions []string
	var visit func(any, bool) (any, error)
	visit = func(value any, secretSlot bool) (any, error) {
		switch object := value.(type) {
		case map[string]any:
			if name, ok := object["secret_ref"].(string); ok && len(object) == 1 {
				if !secretSlot {
					return nil, errors.New("Ссылка на секрет допустима только в секретном поле.")
				}
				secret, err := n.readSecret(name)
				if err != nil {
					return nil, err
				}
				redactions = append(redactions, secret)
				return secret, nil
			}
			for key, child := range object {
				resolved, err := visit(child, isSecretKey(key) || slices.Contains(secrets, key))
				if err != nil {
					return nil, err
				}
				object[key] = resolved
			}
		case []any:
			for i, child := range object {
				resolved, err := visit(child, false)
				if err != nil {
					return nil, err
				}
				object[i] = resolved
			}
		}
		return value, nil
	}
	if _, err := visit(values, false); err != nil {
		return nil, nil, err
	}
	return values, redactions, nil
}

var inlineSecret = regexp.MustCompile(`(?i)(password|passwd|passphrase|token|secret|private[-_ ]?key)(["']?\s*[:=]\s*)([^\s,}]+)`)

func printable(data []byte, redactions []string) string {
	text, _ := renderOutput(data, redactions)
	return text
}

func renderOutput(data []byte, redactions []string) (string, bool) {
	var obj any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if decoder.Decode(&obj) == nil && decoder.Decode(new(any)) == io.EOF {
		redactResult(obj)
		var display bytes.Buffer
		encoder := json.NewEncoder(&display)
		encoder.SetEscapeHTML(false)
		if len(data) <= 8<<10 {
			encoder.SetIndent("", "  ")
		}
		if err := encoder.Encode(obj); err == nil {
			data = bytes.TrimSuffix(display.Bytes(), []byte{'\n'})
		}
	}
	text := redactKnown(string(data), redactions)
	text = stripControls(inlineSecret.ReplaceAllString(text, "$1$2[скрыто]"))
	if strings.TrimSpace(text) == "" {
		return "Команда завершилась.", true
	}
	if len(text) <= machineLimit {
		return text, true
	}
	// Reserve space for the explanation and cut between UTF-8 code points.
	const warning = "\n… Вывод ограничен одним МиБ."
	end := machineLimit - len(warning)
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end] + warning, false
}

func redactKnown(text string, redactions []string) string {
	if len(redactions) == 0 {
		return text
	}
	variants := make([]string, 0, 2*len(redactions))
	for _, value := range redactions {
		if value != "" {
			escaped, _ := json.Marshal(value)
			variants = append(variants, value, string(escaped[1:len(escaped)-1]))
		}
	}
	sort.Slice(variants, func(i, j int) bool { return len(variants[i]) > len(variants[j]) })
	pairs := make([]string, 0, 2*len(variants))
	for _, variant := range variants {
		pairs = append(pairs, variant, "[скрыто]")
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

func redactResult(value any) {
	switch object := value.(type) {
	case map[string]any:
		for key, child := range object {
			if isSecretKey(key) {
				object[key] = "[скрыто]"
			} else {
				redactResult(child)
			}
		}
	case []any:
		for _, child := range object {
			redactResult(child)
		}
	}
}

var _ Executor = (*Native)(nil)
