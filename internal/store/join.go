package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
)

// JoinDevices folds an older record of the same computer into the one that is reporting now, then removes the older
// one. The newer record keeps its own identity and its own permission to be fixed. It takes over what people decided
// about the computer, how long each vulnerability has been there, and what was already done to it.
func (s *Store) JoinDevices(ctx context.Context, keepID, oldID string) error {
	if keepID == oldID {
		return fmt.Errorf("a record cannot be joined to itself")
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		tags := func(id string) (list []string, err error) {
			var raw string
			if err := tx.QueryRowContext(ctx, `SELECT tags_json FROM devices WHERE id = ?`, id).Scan(&raw); err != nil {
				return nil, err
			}
			if raw == "" {
				return nil, nil
			}
			return list, json.Unmarshal([]byte(raw), &list)
		}
		kept, err := tags(keepID)
		if err != nil {
			return err
		}
		old, err := tags(oldID)
		if err != nil {
			return err
		}
		for _, t := range old {
			if !slices.Contains(kept, t) {
				kept = append(kept, t)
			}
		}
		all, err := json.Marshal(sanitizeTags(kept))
		if err != nil {
			return err
		}
		for _, step := range []struct {
			sql  string
			args []any
		}{
			{`UPDATE devices SET tags_json = ?,
				rollout_ring = (SELECT rollout_ring FROM devices WHERE id = ?),
				internet_facing = MAX(internet_facing, (SELECT internet_facing FROM devices WHERE id = ?)),
				criticality = CASE WHEN criticality = 'standard' THEN (SELECT criticality FROM devices WHERE id = ?) ELSE criticality END,
				domains = CASE WHEN domains = '' THEN (SELECT domains FROM devices WHERE id = ?) ELSE domains END
			  WHERE id = ?`, []any{string(all), oldID, oldID, oldID, oldID, keepID}},
			// Enrolling again does not give anybody more time to patch.
			{`UPDATE vuln_findings SET first_detected_at = MIN(first_detected_at, COALESCE((
				SELECT o.first_detected_at FROM vuln_findings o
				WHERE o.device_id = ? AND o.cve_id = vuln_findings.cve_id AND o.software_name = vuln_findings.software_name AND o.status <> 'resolved'
			  ), first_detected_at)) WHERE device_id = ?`, []any{oldID, keepID}},
			{`UPDATE vuln_exceptions SET device_id = ? WHERE device_id = ?`, []any{keepID, oldID}},
			// Only what already ran moves. The rest was approved for the older record, so it goes with it.
			{`UPDATE heal_tasks SET device_id = ? WHERE device_id = ? AND completed_at <> ''`, []any{keepID, oldID}},
			{`UPDATE psa_tickets SET device_id = ? WHERE device_id = ?`, []any{keepID, oldID}},
			{`DELETE FROM devices WHERE id = ?`, []any{oldID}},
		} {
			if _, err := tx.ExecContext(ctx, step.sql, step.args...); err != nil {
				return err
			}
		}
		return nil
	})
}
