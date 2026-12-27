package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// Delivery is where an alert or ticket is up to on its way to another system.
type Delivery struct {
	Status        string    `json:"delivery_status"` // see package deliver
	Attempts      int       `json:"attempts,omitempty"`
	NextAttemptAt time.Time `json:"next_attempt_at,omitzero"`
	Error         string    `json:"delivery_error,omitempty"`
}

func optionalStamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return stamp(t)
}

// AlertChannel is a Microsoft Teams channel or webhook that receives alerts. Its address usually contains a
// secret, so it is encrypted in the database and never leaves through the API.
type AlertChannel struct {
	ID         string    `json:"id"`
	Provider   string    `json:"provider"` // teams, webhook
	Name       string    `json:"name"`
	URL        string    `json:"-"`
	EventTypes []string  `json:"event_types"`
	Enabled    bool      `json:"enabled"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// AlertEvent is one alert for one channel.
type AlertEvent struct {
	ID          string         `json:"id"`
	ChannelID   string         `json:"channel_id"`
	ChannelName string         `json:"channel_name"`
	Provider    string         `json:"provider"`
	EventType   string         `json:"event_type"`
	Severity    string         `json:"severity"`
	Title       string         `json:"title"`
	Summary     string         `json:"summary"`
	Payload     map[string]any `json:"payload,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
	Delivery
}

// PSAConfig is a ticketing system that gets a ticket when Auto-Heal fails.
type PSAConfig struct {
	ID                  string    `json:"id"`
	Provider            string    `json:"provider"` // jira, servicenow, zendesk, webhook
	Name                string    `json:"name"`
	URL                 string    `json:"-"`
	ProjectKey          string    `json:"project_key"`
	IssueType           string    `json:"issue_type,omitempty"` // Jira only
	User                string    `json:"user,omitempty"`
	Secret              string    `json:"-"`
	Enabled             bool      `json:"enabled"`
	AutoCreateOnFailure bool      `json:"auto_create_on_failure"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// PSATicket is a ticket about a failed Auto-Heal task.
type PSATicket struct {
	ID       string `json:"id"`
	ConfigID string `json:"config_id"`
	Provider string `json:"provider"`
	// ExternalRef is the number the ticketing system gave the ticket. It is empty until there is one.
	ExternalRef string         `json:"external_ref"`
	HealJobID   string         `json:"heal_job_id"`
	HealTaskID  string         `json:"heal_task_id"`
	DeviceID    string         `json:"device_id"`
	Title       string         `json:"title"`
	Summary     string         `json:"summary"`
	Status      string         `json:"status"`
	Payload     map[string]any `json:"payload,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
	Delivery
}

func channelLabel(id string) string { return "alert_channel:" + id }

// UpsertAlertChannel saves an alert channel.
func (s *Store) UpsertAlertChannel(ctx context.Context, ch AlertChannel) error {
	if ch.ID == "" {
		ch.ID = uuid.NewString()
	}
	if len(ch.EventTypes) == 0 {
		ch.EventTypes = []string{"*"}
	}
	events, _ := json.Marshal(ch.EventTypes)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO alert_channels (id, provider, name, endpoint_url, event_types_json, enabled, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET provider = excluded.provider, name = excluded.name, endpoint_url = excluded.endpoint_url,
			event_types_json = excluded.event_types_json, enabled = excluded.enabled, updated_at = excluded.updated_at
	`, ch.ID, ch.Provider, ch.Name, s.box.Seal(channelLabel(ch.ID), ch.URL), string(events), boolInt(ch.Enabled), stamp(time.Now()))
	return err
}

// ListAlertChannels returns every alert channel, by name.
func (s *Store) ListAlertChannels(ctx context.Context) ([]AlertChannel, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, provider, name, endpoint_url, event_types_json, enabled, updated_at FROM alert_channels ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AlertChannel, 0)
	for rows.Next() {
		var ch AlertChannel
		var sealed, events, updated string
		if err := rows.Scan(&ch.ID, &ch.Provider, &ch.Name, &sealed, &events, &ch.Enabled, &updated); err != nil {
			return nil, err
		}
		// One that cannot be read is still listed, so that it can be fixed or deleted.
		ch.URL, _, _ = s.box.Open(channelLabel(ch.ID), sealed)
		_ = json.Unmarshal([]byte(events), &ch.EventTypes)
		ch.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
		out = append(out, ch)
	}
	return out, rows.Err()
}

// DeleteAlertChannel removes an alert channel.
func (s *Store) DeleteAlertChannel(ctx context.Context, id string) error {
	return s.deleteOne(ctx, `DELETE FROM alert_channels WHERE id = ?`, id)
}

func (s *Store) deleteOne(ctx context.Context, query, id string) error {
	res, err := s.db.ExecContext(ctx, query, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

const alertColumns = `id, channel_id, channel_name, provider, event_type, severity, title, summary, payload_json, created_at, delivery_status, attempts, next_attempt_at, last_error`

// CreateAlertEvent saves an alert.
func (s *Store) CreateAlertEvent(ctx context.Context, ev *AlertEvent) error {
	if ev.ID == "" {
		ev.ID = uuid.NewString()
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	payload, _ := json.Marshal(ev.Payload)
	_, err := s.db.ExecContext(ctx, `INSERT INTO alert_events (`+alertColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.ID, ev.ChannelID, ev.ChannelName, ev.Provider, ev.EventType, ev.Severity, ev.Title, ev.Summary, string(payload), stamp(ev.CreatedAt),
		ev.Status, ev.Attempts, optionalStamp(ev.NextAttemptAt), ev.Error)
	return err
}

func (s *Store) queryAlerts(ctx context.Context, clause string, args ...any) ([]AlertEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+alertColumns+` FROM alert_events `+clause, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AlertEvent, 0)
	for rows.Next() {
		var ev AlertEvent
		var payload, created, next string
		if err := rows.Scan(&ev.ID, &ev.ChannelID, &ev.ChannelName, &ev.Provider, &ev.EventType, &ev.Severity, &ev.Title, &ev.Summary,
			&payload, &created, &ev.Status, &ev.Attempts, &next, &ev.Error); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(payload), &ev.Payload)
		ev.CreatedAt, _ = time.Parse(time.RFC3339, created)
		ev.NextAttemptAt, _ = time.Parse(time.RFC3339, next)
		out = append(out, ev)
	}
	return out, rows.Err()
}

// ListAlertEvents returns recent alerts, newest first.
func (s *Store) ListAlertEvents(ctx context.Context, limit int) ([]AlertEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	return s.queryAlerts(ctx, `ORDER BY created_at DESC, rowid DESC LIMIT ?`, limit)
}

// DueAlerts returns alerts that are ready to be sent, oldest first.
func (s *Store) DueAlerts(ctx context.Context, now time.Time) ([]AlertEvent, error) {
	return s.queryAlerts(ctx, `WHERE delivery_status = 'waiting' AND next_attempt_at <= ? ORDER BY created_at, rowid LIMIT 200`, stamp(now))
}

// SaveAlertDelivery records an attempt to send an alert.
func (s *Store) SaveAlertDelivery(ctx context.Context, id string, d Delivery) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alert_events SET delivery_status = ?, attempts = ?, next_attempt_at = ?, last_error = ? WHERE id = ?`,
		d.Status, d.Attempts, optionalStamp(d.NextAttemptAt), d.Error, id)
	return err
}

func psaLabel(id string) string { return "psa_config:" + id }

// UpsertPSAConfig saves a ticketing system.
func (s *Store) UpsertPSAConfig(ctx context.Context, cfg PSAConfig) error {
	if cfg.ID == "" {
		cfg.ID = uuid.NewString()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO psa_configs (id, provider, name, endpoint_url, project_key, issue_type, auth_user, auth_secret, enabled, auto_create_on_failure, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET provider = excluded.provider, name = excluded.name, endpoint_url = excluded.endpoint_url,
			project_key = excluded.project_key, issue_type = excluded.issue_type, auth_user = excluded.auth_user, auth_secret = excluded.auth_secret,
			enabled = excluded.enabled, auto_create_on_failure = excluded.auto_create_on_failure, updated_at = excluded.updated_at
	`, cfg.ID, cfg.Provider, cfg.Name, s.box.Seal(psaLabel(cfg.ID)+":url", cfg.URL), cfg.ProjectKey, cfg.IssueType, cfg.User,
		s.box.Seal(psaLabel(cfg.ID)+":secret", cfg.Secret), boolInt(cfg.Enabled), boolInt(cfg.AutoCreateOnFailure), stamp(time.Now()))
	return err
}

// ListPSAConfigs returns every ticketing system.
func (s *Store) ListPSAConfigs(ctx context.Context) ([]PSAConfig, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, provider, name, endpoint_url, project_key, issue_type, auth_user, auth_secret, enabled, auto_create_on_failure, updated_at
		FROM psa_configs ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]PSAConfig, 0)
	for rows.Next() {
		var c PSAConfig
		var url, secret, updated string
		if err := rows.Scan(&c.ID, &c.Provider, &c.Name, &url, &c.ProjectKey, &c.IssueType, &c.User, &secret, &c.Enabled, &c.AutoCreateOnFailure, &updated); err != nil {
			return nil, err
		}
		c.URL, _, _ = s.box.Open(psaLabel(c.ID)+":url", url)
		c.Secret, _, _ = s.box.Open(psaLabel(c.ID)+":secret", secret)
		c.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeletePSAConfig removes a ticketing system.
func (s *Store) DeletePSAConfig(ctx context.Context, id string) error {
	return s.deleteOne(ctx, `DELETE FROM psa_configs WHERE id = ?`, id)
}

const ticketColumns = `id, config_id, provider, external_ref, heal_job_id, heal_task_id, device_id, title, summary, status, payload_json, created_at, delivery_status, attempts, next_attempt_at, last_error`

// CreatePSATicket saves a ticket.
func (s *Store) CreatePSATicket(ctx context.Context, t *PSATicket) error {
	if t.ID == "" {
		t.ID = uuid.NewString()
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	payload, _ := json.Marshal(t.Payload)
	_, err := s.db.ExecContext(ctx, `INSERT INTO psa_tickets (`+ticketColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.ConfigID, t.Provider, t.ExternalRef, t.HealJobID, t.HealTaskID, t.DeviceID, t.Title, t.Summary, t.Status, string(payload), stamp(t.CreatedAt),
		t.Delivery.Status, t.Attempts, optionalStamp(t.NextAttemptAt), t.Error)
	return err
}

func (s *Store) queryTickets(ctx context.Context, clause string, args ...any) ([]PSATicket, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+ticketColumns+` FROM psa_tickets `+clause, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]PSATicket, 0)
	for rows.Next() {
		var t PSATicket
		var payload, created, next string
		if err := rows.Scan(&t.ID, &t.ConfigID, &t.Provider, &t.ExternalRef, &t.HealJobID, &t.HealTaskID, &t.DeviceID, &t.Title, &t.Summary, &t.Status,
			&payload, &created, &t.Delivery.Status, &t.Attempts, &next, &t.Error); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(payload), &t.Payload)
		t.CreatedAt, _ = time.Parse(time.RFC3339, created)
		t.NextAttemptAt, _ = time.Parse(time.RFC3339, next)
		out = append(out, t)
	}
	return out, rows.Err()
}

// ListPSATickets returns every ticket, newest first.
func (s *Store) ListPSATickets(ctx context.Context) ([]PSATicket, error) {
	return s.queryTickets(ctx, `ORDER BY created_at DESC, rowid DESC`)
}

// DueTickets returns tickets that are ready to be sent, oldest first.
func (s *Store) DueTickets(ctx context.Context, now time.Time) ([]PSATicket, error) {
	return s.queryTickets(ctx, `WHERE delivery_status = 'waiting' AND next_attempt_at <= ? ORDER BY created_at, rowid LIMIT 200`, stamp(now))
}

// SaveTicketDelivery records an attempt to create a ticket, and its number once it has one.
func (s *Store) SaveTicketDelivery(ctx context.Context, id, externalRef string, d Delivery) error {
	_, err := s.db.ExecContext(ctx, `UPDATE psa_tickets SET external_ref = ?, delivery_status = ?, attempts = ?, next_attempt_at = ?, last_error = ? WHERE id = ?`,
		externalRef, d.Status, d.Attempts, optionalStamp(d.NextAttemptAt), d.Error, id)
	return err
}
