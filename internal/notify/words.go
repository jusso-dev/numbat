package notify

import (
	"fmt"
	"strings"
)

func some(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// NewCriticalPaths words an alert about ways in that were not there before. foundBy finishes "found by", such as "the
// daily check".
func NewCriticalPaths(added, critical, total int, foundBy string) Event {
	them := "Someone outside could use it today."
	if added != 1 {
		them = "Someone outside could use them today."
	}
	return Event{
		EventType: "attack_path.critical_discovered",
		Severity:  "critical",
		Title:     some(added, "new critical attack path", "new critical attack paths"),
		Summary:   fmt.Sprintf("Found by %s. %s Attack paths in Numbat shows what breaks each one.", foundBy, them),
		Facts:     map[string]string{"Critical paths": fmt.Sprint(critical), "All paths": fmt.Sprint(total)},
	}
}

// OverTheLimit words an alert about a scheduled check that found more than somebody said was acceptable.
func OverTheLimit(check string, critical, criticalLimit, score, scoreLimit int) Event {
	ev := Event{
		EventType: "attack_path.risk_gate_breached",
		Severity:  "critical",
		Title:     some(critical, "critical attack path", "critical attack paths") + ", which is over the limit",
		Summary:   fmt.Sprintf("The scheduled check %q allows %d. Attack paths in Numbat shows which fixes close the most.", check, criticalLimit),
		Facts:     map[string]string{"Critical paths": fmt.Sprint(critical), "Limit": fmt.Sprint(criticalLimit)},
	}
	if criticalLimit <= 0 || critical <= criticalLimit {
		ev.Title = "The risk from attack paths is over the limit"
		ev.Summary = fmt.Sprintf("The scheduled check %q allows a score of %d out of 100, and it is %d. Attack paths in Numbat shows which fixes close the most.", check, scoreLimit, score)
		ev.Facts = map[string]string{"Critical paths": fmt.Sprint(critical), "Score": fmt.Sprint(score), "Limit": fmt.Sprint(scoreLimit)}
	}
	return ev
}

// AuditAltered words an alert about an audit log that does not match its own record.
func AuditAltered(entry int64, reason string) Event {
	return Event{
		EventType: "audit.chain_corrupted",
		Severity:  "critical",
		Title:     "The audit log was altered",
		Summary:   fmt.Sprintf("Entry %d does not match: %s. Treat this as a security incident. Keep a copy of the database, and find out who could change it.", entry, strings.TrimRight(reason, ".")),
		Facts:     map[string]string{"First entry that does not match": fmt.Sprint(entry)},
	}
}

// PathsNeedAttention words an alert about fixes that are late and accepted risks that are about to end.
func PathsNeedAttention(overdue, ending int, owners []string) Event {
	var title, summary []string
	facts := map[string]string{}
	if overdue > 0 {
		title = append(title, some(overdue, "attack path is overdue", "attack paths are overdue"))
		facts["Overdue"] = fmt.Sprint(overdue)
		if len(owners) > 0 {
			summary = append(summary, "Responsible: "+strings.Join(owners, ", ")+".")
		} else {
			summary = append(summary, "Nobody is responsible.")
		}
	}
	if ending > 0 {
		title = append(title, some(ending, "accepted risk ends within 3 days", "accepted risks end within 3 days"))
		facts["Accepted risks ending"] = fmt.Sprint(ending)
		summary = append(summary, "When an accepted risk ends, its attack path counts again.")
	}
	return Event{
		EventType: "attack_path.sla_overdue", Severity: "high",
		Title: strings.Join(title, ", and "), Summary: strings.Join(summary, " "), Facts: facts,
	}
}
