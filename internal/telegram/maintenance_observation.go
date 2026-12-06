package telegram

import (
	"fmt"
	"time"
)

type maintenanceJournal struct {
	Schema       string
	PlanDigest   string
	Phase        string
	RootID       string
	InputDigest  string
	PolicyDigest string
}

func (n *Native) observeMaintenancePlan(action string, values map[string]any) *HostObservation {
	digest, ok := values["plan_digest"].(string)
	if !ok || !releaseHash.MatchString(digest) {
		return nil
	}
	switch action {
	case "pluto.adopt":
		var journal, activation maintenanceJournal
		written, err := n.readPlutoRecord("indexed-adoption.json", &journal)
		if err != nil || journal.Schema != "pluto.adoption-progress.v1" || journal.PlanDigest != digest ||
			journal.Phase != "COMPLETE" || !releaseHash.MatchString(journal.InputDigest) {
			return nil
		}
		if _, err := n.readPlutoRecord("indexed-activation.json", &activation); err != nil ||
			activation.Schema != "pluto.indexed-activation.v1" || activation.PlanDigest != digest ||
			activation.Phase != "COMPLETE" || activation.RootID == "" {
			return nil
		}
		return recordedPlan(written, "Pluto записал завершение миграции по согласованному плану "+digest[:12]+".")
	case "pluto.policy-apply", "pluto.namespace-apply":
		var journal maintenanceJournal
		written, err := n.readPlutoRecord("policy-apply.json", &journal)
		if err != nil || journal.Schema != "pluto.policy-apply.v1" || journal.PlanDigest != digest ||
			journal.Phase != "COMPLETE" || journal.RootID == "" || !releaseHash.MatchString(journal.PolicyDigest) {
			return nil
		}
		return recordedPlan(written, "Pluto записал применение политики по согласованному плану "+digest[:12]+".")
	case "pluto.source-recover-apply":
		source, ok := values["source_id"].(string)
		if !ok || !referenceName.MatchString(source) {
			return nil
		}
		var journal struct {
			Schema, PlanDigest, ConfigSHA256 string
			RootID, SourceID                 string
			Incarnation                      int64
			Backup                           struct{ SHA256 string }
			FullGuardedScanRequired          bool
		}
		written, err := n.readPlutoRecord("source-recovery-"+digest+".json", &journal)
		if err != nil || journal.Schema != "pluto.source-incarnation-recovery.v1" || journal.PlanDigest != digest ||
			journal.RootID == "" || journal.SourceID != source || journal.Incarnation < 1 ||
			!journal.FullGuardedScanRequired || !releaseHash.MatchString(journal.ConfigSHA256) || !releaseHash.MatchString(journal.Backup.SHA256) {
			return nil
		}
		return recordedPlan(written, fmt.Sprintf("Pluto записал восстановление источника %s. Номер поколения источника %d. Требуется полный проверочный проход.", source, journal.Incarnation))
	default:
		return nil
	}
}

func recordedPlan(writtenAt time.Time, summary string) *HostObservation {
	observation := observed(summary, true)
	observation.JournalAt = &writtenAt
	return observation
}
