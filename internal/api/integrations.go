package api

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/internal/notify"
	"github.com/jusso-dev/numbat/internal/store"
)

// Alert channels and ticketing systems. Their addresses and credentials go in through these handlers and
// never come back out. People see only enough of an address to recognise it.

type channelView struct {
	store.AlertChannel
	Endpoint string `json:"endpoint"`
	Problem  string `json:"problem,omitempty"`
}

const unreadable = "Its address can no longer be read. Enter it again."

func channelViews(channels []store.AlertChannel) []channelView {
	out := make([]channelView, 0, len(channels))
	for _, ch := range channels {
		v := channelView{AlertChannel: ch, Endpoint: deliver.Mask(ch.URL)}
		if ch.URL == "" {
			v.Problem = unreadable
		}
		out = append(out, v)
	}
	return out
}

type psaView struct {
	store.PSAConfig
	Endpoint  string `json:"endpoint"`
	HasSecret bool   `json:"has_secret"`
	Problem   string `json:"problem,omitempty"`
}

func psaViews(configs []store.PSAConfig) []psaView {
	out := make([]psaView, 0, len(configs))
	for _, c := range configs {
		v := psaView{PSAConfig: c, Endpoint: deliver.Mask(c.URL), HasSecret: c.Secret != ""}
		if c.URL == "" {
			v.Problem = unreadable
		}
		out = append(out, v)
	}
	return out
}

func (s *Server) alertDispatcher() *notify.Dispatcher {
	if s.deps.Notify != nil {
		return s.deps.Notify
	}
	return notify.NewDispatcher(s.deps.Store, "", s.quietClient())
}

func (s *Server) ticketing() *heal.PSAClient {
	if s.deps.Tickets != nil {
		return s.deps.Tickets
	}
	return heal.NewPSAClient(s.deps.Store, s.quietClient())
}

// quietClient is for servers that were not given a way to send, which are sample estates and tests.
func (s *Server) quietClient() *deliver.Client {
	c := deliver.New(nil, false)
	c.SetSample(true)
	return c
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	channels, err := s.deps.Store.ListAlertChannels(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "alert channels could not be read")
		return
	}
	events, err := s.deps.Store.ListAlertEvents(r.Context(), 50)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "alerts could not be read")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": channelViews(channels), "events": events})
}

func (s *Server) handleSaveAlertChannel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		store.AlertChannel
		URL string `json:"endpoint_url"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid alert channel")
		return
	}
	ch := body.AlertChannel
	ch.Name, ch.URL = strings.TrimSpace(ch.Name), strings.TrimSpace(body.URL)
	if ch.Name == "" {
		writeError(w, http.StatusBadRequest, "give the channel a name")
		return
	}
	if ch.Provider != "teams" && ch.Provider != "webhook" {
		writeError(w, http.StatusBadRequest, "a channel is either teams or webhook")
		return
	}
	if ch.ID == "" {
		ch.ID = uuid.NewString()
	} else if ch.URL == "" {
		channels, err := s.deps.Store.ListAlertChannels(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "alert channels could not be read")
			return
		}
		if i := slices.IndexFunc(channels, func(c store.AlertChannel) bool { return c.ID == ch.ID }); i >= 0 {
			ch.URL = channels[i].URL
		}
	}
	if err := s.alertDispatcher().CheckURL(ch.URL); err != nil {
		writeRefusal(w, err)
		return
	}
	if err := s.deps.Store.UpsertAlertChannel(r.Context(), ch); err != nil {
		writeError(w, http.StatusInternalServerError, "the channel could not be saved")
		return
	}
	s.recordAccess(r, "alerts.channel.saved", "alert_channel", ch.ID, map[string]any{"provider": ch.Provider, "name": ch.Name, "enabled": ch.Enabled, "endpoint": deliver.Mask(ch.URL)})
	writeJSON(w, http.StatusCreated, map[string]any{"channel": channelViews([]store.AlertChannel{ch})[0]})
}

func (s *Server) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request) {
	s.deleteIntegration(w, r, s.deps.Store.DeleteAlertChannel, "alerts.channel.deleted", "alert_channel")
}

func (s *Server) handleDeletePSAConfig(w http.ResponseWriter, r *http.Request) {
	s.deleteIntegration(w, r, s.deps.Store.DeletePSAConfig, "psa.config.deleted", "psa_config")
}

func (s *Server) deleteIntegration(w http.ResponseWriter, r *http.Request, del func(context.Context, string) error, action, resource string) {
	id := r.PathValue("id")
	switch err := del(r.Context(), id); {
	case errors.Is(err, sql.ErrNoRows):
		writeError(w, http.StatusNotFound, "that has already been deleted")
	case err != nil:
		writeError(w, http.StatusInternalServerError, "it could not be deleted")
	default:
		s.recordAccess(r, action, resource, id, nil)
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": id})
	}
}

// handleTestAlert sends a test to one channel, or to every channel that is turned on, and waits for the
// answer so that the person testing sees whether it worked.
func (s *Server) handleTestAlert(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChannelID string `json:"channel_id"`
	}
	if err := decodeJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid test request")
		return
	}
	channels, err := s.deps.Store.ListAlertChannels(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "alert channels could not be read")
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	org, _, _ := s.deps.Store.GetSetting(r.Context(), "organisation_name")
	events := make([]store.AlertEvent, 0, len(channels))
	for _, ch := range channels {
		if ch.ID != body.ChannelID && (body.ChannelID != "" || !ch.Enabled) {
			continue
		}
		ev, err := s.alertDispatcher().Test(r.Context(), ch.ID, notify.Event{
			EventType: "alert.test", Severity: "info", Title: "Test alert",
			Summary: fmt.Sprintf("%s sent this from Numbat to check that alerts arrive. There is nothing to do.", p.Email),
			Facts:   map[string]string{"Organisation": org, "Channel": ch.Name},
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "the test could not be sent")
			return
		}
		if ev != nil {
			events = append(events, *ev)
		}
	}
	if len(events) == 0 {
		writeError(w, http.StatusBadRequest, "there is no channel to test")
		return
	}
	s.recordAccess(r, "alerts.test.dispatched", "alert_channel", cmp.Or(body.ChannelID, "all_enabled"), map[string]any{"sent": len(events)})
	writeJSON(w, http.StatusCreated, map[string]any{"events": events})
}

func (s *Server) handleRetryAlert(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.deps.Store.SaveAlertDelivery(r.Context(), id, store.Delivery{Status: deliver.Waiting}); err != nil {
		writeError(w, http.StatusInternalServerError, "it could not be sent again")
		return
	}
	if err := s.alertDispatcher().DeliverDue(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, "it could not be sent again")
		return
	}
	s.recordAccess(r, "alerts.event.retried", "alert_event", id, nil)
	s.handleListAlerts(w, r)
}

func (s *Server) handleGetPSA(w http.ResponseWriter, r *http.Request) {
	configs, err := s.deps.Store.ListPSAConfigs(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ticketing systems could not be read")
		return
	}
	tickets, err := s.deps.Store.ListPSATickets(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "tickets could not be read")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"configs": psaViews(configs), "tickets": tickets})
}

func (s *Server) handleSavePSAConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		store.PSAConfig
		URL    string `json:"endpoint_url"`
		Secret string `json:"secret"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid ticketing system")
		return
	}
	cfg := body.PSAConfig
	cfg.URL, cfg.Secret = strings.TrimSpace(body.URL), strings.TrimSpace(body.Secret)
	cfg.Name, cfg.ProjectKey, cfg.User = strings.TrimSpace(cfg.Name), strings.TrimSpace(cfg.ProjectKey), strings.TrimSpace(cfg.User)
	if cfg.ID == "" {
		cfg.ID = uuid.NewString()
	} else {
		configs, err := s.deps.Store.ListPSAConfigs(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "ticketing systems could not be read")
			return
		}
		if i := slices.IndexFunc(configs, func(c store.PSAConfig) bool { return c.ID == cfg.ID }); i >= 0 {
			// A saved secret only ever goes to the address it was saved for. Otherwise someone could point the
			// system at their own server to collect it.
			if cfg.URL == "" || cfg.URL == configs[i].URL {
				cfg.URL = configs[i].URL
				cfg.Secret = cmp.Or(cfg.Secret, configs[i].Secret)
			}
		}
	}
	switch {
	case !slices.Contains([]string{"jira", "servicenow", "zendesk", "webhook"}, cfg.Provider):
		writeError(w, http.StatusBadRequest, "choose Jira, ServiceNow, Zendesk or a webhook")
		return
	case cfg.Name == "":
		writeError(w, http.StatusBadRequest, "give the ticketing system a name")
		return
	case cfg.Provider == "jira" && cfg.ProjectKey == "":
		writeError(w, http.StatusBadRequest, "Jira needs a project key, such as SEC")
		return
	case cfg.Provider != "webhook" && cfg.Secret == "":
		writeError(w, http.StatusBadRequest, "enter the API token or password. It has to be entered again if the address changes")
		return
	}
	address, err := s.ticketing().TicketURL(cfg.Provider, cfg.URL)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	cfg.URL = address
	if err := s.deps.Store.UpsertPSAConfig(r.Context(), cfg); err != nil {
		writeError(w, http.StatusInternalServerError, "the ticketing system could not be saved")
		return
	}
	s.recordAccess(r, "psa.config.saved", "psa_config", cfg.ID, map[string]any{"provider": cfg.Provider, "name": cfg.Name, "enabled": cfg.Enabled, "endpoint": deliver.Mask(cfg.URL)})
	writeJSON(w, http.StatusOK, map[string]any{"config": psaViews([]store.PSAConfig{cfg})[0]})
}

func (s *Server) handleTestPSA(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ConfigID string `json:"config_id"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "say which ticketing system to test")
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	ticket, err := s.ticketing().Test(r.Context(), body.ConfigID, p.Email)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the test ticket could not be created")
		return
	}
	if ticket == nil {
		writeError(w, http.StatusNotFound, "that ticketing system no longer exists")
		return
	}
	s.recordAccess(r, "psa.webhook.tested", "psa_config", body.ConfigID, map[string]any{"result": ticket.Delivery.Status, "ticket": ticket.ExternalRef})
	writeJSON(w, http.StatusCreated, map[string]any{"ticket": ticket})
}

func (s *Server) handleRetryTicket(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.deps.Store.SaveTicketDelivery(r.Context(), id, "", store.Delivery{Status: deliver.Waiting}); err != nil {
		writeError(w, http.StatusInternalServerError, "it could not be sent again")
		return
	}
	if err := s.ticketing().DeliverDue(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, "it could not be sent again")
		return
	}
	s.recordAccess(r, "psa.ticket.retried", "psa_ticket", id, nil)
	s.handleGetPSA(w, r)
}
