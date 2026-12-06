package telegram

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProgressSummaryUsesDaemonEstimateOnlyWhenAvailable(t *testing.T) {
	for _, item := range []struct {
		name, status string
		expected     []string
		excluded     []string
	}{
		{
			name: "legacy run with estimate",
			status: `{"running":true,"observation":{"enabled":true,"nextRunAt":"2026-12-06T01:00:00+03:00"},
				"progress":{"runId":"local-run","state":"active","attempt":2,"elapsedMs":63000,"checkedFiles":4,
				"totalFiles":7,"publishedFiles":3,"dataRequestBytes":4096,"etaState":"estimate_file_checks","etaSeconds":46}}`,
			expected: []string{"Прошло 1 мин 03 с", "Проверено файлов 4 из 7", "Опубликовано файлов в попытке 3", "Осталось примерно 46 с", "22:00:00 UTC"},
		},
		{
			name: "indexed run with unknown total",
			status: `{"running":true,"progress":{"runId":"local-indexed","state":"observing","attempt":1,"elapsedMs":5000,
				"checkedFiles":6,"publishedFiles":2,"dataRequestBytes":16,"etaState":"unavailable_observing"}}`,
			expected: []string{"Наблюдение за изменениями", "Общее число пока неизвестно"},
			excluded: []string{"Осталось примерно", "Проверено файлов 6 из 0"},
		},
		{
			name:     "idle after restart",
			status:   `{"running":false,"observation":{"enabled":false}}`,
			expected: []string{"по расписанию приостановлено", "Нет данных"},
			excluded: []string{"Попытка 0", "Проверено файлов 0"},
		},
		{
			name: "completed without payload",
			status: `{"running":false,"progress":{"runId":"local-run","state":"completed","attempt":1,"checkedFiles":7,
				"totalFiles":7,"etaState":"completed","noDataPayload":true}}`,
			expected: []string{"Завершён", "Цикл завершён без передачи данных файлов"},
			excluded: []string{"Осталось примерно"},
		},
	} {
		t.Run(item.name, func(t *testing.T) {
			var status plutoStatus
			if err := json.Unmarshal([]byte(item.status), &status); err != nil {
				t.Fatal(err)
			}
			summary := status.progressSummary()
			for _, expected := range item.expected {
				if !strings.Contains(summary, expected) {
					t.Fatalf("missing %q in progress:\n%s", expected, summary)
				}
			}
			for _, excluded := range item.excluded {
				if strings.Contains(summary, excluded) {
					t.Fatalf("unexpected %q in progress:\n%s", excluded, summary)
				}
			}
		})
	}
}

func TestBackupStartHasProgressButtonAndDistinctAcknowledgement(t *testing.T) {
	bot, _, _, _ := harness(t)
	job := Job{Action: "pluto.run", Phase: Completed}
	notice := bot.jobNotice(job)
	if !strings.Contains(notice.Text, "Запуск принят") || strings.Contains(notice.Text, "Завершено") ||
		len(notice.Keyboard) != 2 || notice.Keyboard[1][0].Data != "/run pluto.progress" {
		t.Fatalf("copy acknowledgement did not lead to the progress command: %+v", notice)
	}
}
