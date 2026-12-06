package telegram

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const statusAction = "pluto.status"
const progressAction = "pluto.progress"

func isPlutoTelemetry(action string) bool {
	return action == statusAction || action == progressAction
}

func submittedTelemetry(text string) string {
	rest, command := strings.CutPrefix(strings.TrimSpace(text), "/run ")
	if !command {
		return ""
	}
	action, _, _ := strings.Cut(strings.TrimSpace(rest), " ")
	if isPlutoTelemetry(action) {
		return action
	}
	return ""
}

type copyProgress struct {
	RunID         string `json:"runId"`
	State         string `json:"state"`
	ElapsedMS     int64  `json:"elapsedMs"`
	Checked       int64  `json:"checkedFiles"`
	Published     int64  `json:"publishedFiles"`
	Total         *int64 `json:"totalFiles"`
	Attempt       int64  `json:"attempt"`
	DataBytes     int64  `json:"dataRequestBytes"`
	ETAState      string `json:"etaState"`
	ETASeconds    *int64 `json:"etaSeconds"`
	NoDataPayload bool   `json:"noDataPayload"`
}

func (status plutoStatus) progressSummary() string {
	var text strings.Builder
	if status.Observation.Enabled != nil {
		schedule := "Копирование по расписанию приостановлено."
		if *status.Observation.Enabled {
			schedule = "Копирование по расписанию включено."
		}
		text.WriteString(schedule + "\n")
	}
	if next, err := time.Parse(time.RFC3339, status.Observation.NextRunAt); err == nil {
		text.WriteString("Следующий запуск " + next.UTC().Format("2006-01-02 15:04:05 UTC") + ".\n")
	}
	var progress copyProgress
	if json.Unmarshal(status.Progress, &progress) != nil || progress.RunID == "" {
		if status.Running != nil && *status.Running {
			text.WriteString("Копирование выполняется. Данные о ходе цикла пока недоступны.")
		} else {
			text.WriteString("Нет данных о текущем или последнем цикле в запущенной службе.")
		}
		return text.String()
	}
	state := map[string]string{
		"active": "Выполняется", "waiting": "Ожидание восстановления связи",
		"observing": "Наблюдение за изменениями", "waiting_progress": "Ожидание следующих данных о ходе цикла",
		"completed": "Завершён", "paused": "Приостановлен", "failed": "Завершился с ошибкой",
	}[progress.State]
	if state == "" {
		state = "Статус уточняется"
	}
	if progress.ETAState == "finalizing" {
		state = "Завершает цикл"
	}
	fmt.Fprintf(&text, "%s. Попытка %d. Прошло %s.\n", state, progress.Attempt, copyDuration(progress.ElapsedMS/1000))
	if progress.Total != nil {
		fmt.Fprintf(&text, "Проверено файлов %d из %d.", progress.Checked, *progress.Total)
	} else {
		fmt.Fprintf(&text, "Проверено файлов %d. Общее число пока неизвестно.", progress.Checked)
	}
	fmt.Fprintf(&text, "\nОпубликовано файлов в попытке %d. Данных в запросах %d байт.", progress.Published, progress.DataBytes)
	if progress.ETASeconds != nil && *progress.ETASeconds > 0 && progress.ETAState == "estimate_file_checks" {
		text.WriteString("\nОсталось примерно " + copyDuration(*progress.ETASeconds) + " по оценке проверки файлов.")
	} else if progress.ETAState == "estimating" {
		text.WriteString("\nPluto рассчитывает оставшееся время.")
	}
	if progress.State == "completed" && progress.NoDataPayload {
		text.WriteString("\nЦикл завершён без передачи данных файлов.")
	}
	return text.String()
}

func copyDuration(seconds int64) string {
	if seconds >= 3600 {
		return fmt.Sprintf("%d ч %02d мин %02d с", seconds/3600, seconds/60%60, seconds%60)
	}
	if seconds >= 60 {
		return fmt.Sprintf("%d мин %02d с", seconds/60, seconds%60)
	}
	return fmt.Sprintf("%d с", max(0, seconds))
}
