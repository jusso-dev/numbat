package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maxAnswer bounds one answer, so that a faulty service cannot use up the memory.
const maxAnswer = 64 << 20

// refusal is an answer that a person can do something about.
type refusal struct {
	status int
	says   string
}

func (e *refusal) Error() string {
	switch e.status {
	case http.StatusUnauthorized, http.StatusNonAuthoritativeInfo, http.StatusFound: // Azure DevOps sends its sign-in page
		return "it did not accept the sign-in"
	case http.StatusForbidden:
		return "the app is not allowed to read this"
	case http.StatusNotFound:
		return "it does not exist, or the app may not see it"
	}
	if e.says != "" {
		return fmt.Sprintf("it answered HTTP %d, %s", e.status, e.says)
	}
	return fmt.Sprintf("it answered HTTP %d", e.status)
}

// errPart is for a list that did not come in full.
var errPart = errors.New("only a part of the list came")

// call asks for something and decodes the answer. It waits and tries again when a service is busy.
func call(ctx context.Context, client *http.Client, method, address string, header map[string]string, body []byte, into any) error {
	_, err := callFor(ctx, client, method, address, header, body, into)
	return err
}

// callFor is call, for who needs the headers of the answer as well.
func callFor(ctx context.Context, client *http.Client, method, address string, header map[string]string, body []byte, into any) (http.Header, error) {
	var last error
	for attempt := range 4 {
		req, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		for k, v := range header {
			req.Header.Set(k, v)
		}
		wait := time.Duration(1<<attempt) * retryAfter
		resp, err := client.Do(req)
		if err != nil {
			last = errors.New("it could not be reached")
			var timeout interface{ Timeout() bool }
			if errors.As(err, &timeout) && timeout.Timeout() {
				last = errors.New("it did not answer in time")
			}
		} else {
			raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && readErr == nil {
				if err := json.Unmarshal(raw, into); err != nil {
					return nil, errors.New("its answer could not be understood")
				}
				return resp.Header, nil
			}
			var problem struct {
				Error struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			_ = json.Unmarshal(raw, &problem)
			says, _, _ := strings.Cut(problem.Error.Message, "\n")
			last = &refusal{resp.StatusCode, strings.TrimSuffix(says[:min(200, len(says))], ".")}
			if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 && readErr == nil {
				return nil, last
			}
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 && s <= 60 {
				wait = time.Duration(s) * time.Second
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
	return nil, last
}

// retryAfter is the first wait. Tests make it shorter.
var retryAfter = time.Second

// AzureConfig is how Numbat signs in to Azure: as an app with the Reader role.
type AzureConfig struct {
	TenantID, ClientID, ClientSecret string
	// These are only for tests. Empty means Microsoft's own.
	AuthorityURL, ManagementURL string
}

func (c AzureConfig) configured() bool {
	return c.TenantID != "" && c.ClientID != "" && c.ClientSecret != ""
}

// token signs in as the app.
func (c AzureConfig) token(ctx context.Context, client *http.Client, scope string) (string, error) {
	authority := c.AuthorityURL
	if authority == "" {
		authority = "https://login.microsoftonline.com"
	}
	form := url.Values{"client_id": {c.ClientID}, "client_secret": {c.ClientSecret}, "grant_type": {"client_credentials"}, "scope": {scope}}
	var token struct {
		Access string `json:"access_token"`
	}
	err := call(ctx, client, http.MethodPost, authority+"/"+url.PathEscape(c.TenantID)+"/oauth2/v2.0/token", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte(form.Encode()), &token)
	if err == nil && token.Access == "" {
		err = errors.New("there was no token in the answer")
	}
	return token.Access, err
}

// querier signs in and returns a function that asks Azure Resource Graph.
// https://learn.microsoft.com/rest/api/azureresourcegraph/resourcegraph/resources/resources
func (c AzureConfig) querier(ctx context.Context, client *http.Client) (graphQuerier, error) {
	management := c.ManagementURL
	if management == "" {
		management = "https://management.azure.com"
	}
	token, err := c.token(ctx, client, "https://management.azure.com/.default")
	if err != nil {
		return nil, fmt.Errorf("signing in to Azure failed: %w", err)
	}
	header := map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json"}
	return func(ctx context.Context, query string) ([]azureRow, error) {
		var all []azureRow
		skip := ""
		for range 1000 { // a thousand rows each
			options := map[string]any{"resultFormat": "objectArray", "$top": 1000, "authorizationScopeFilter": "AtScopeAboveAndBelow"}
			if skip != "" {
				options["$skipToken"] = skip
			}
			body, _ := json.Marshal(map[string]any{"query": query, "options": options})
			var page struct {
				Data      []azureRow `json:"data"`
				Skip      string     `json:"$skipToken"`
				Truncated string     `json:"resultTruncated"`
			}
			if err := call(ctx, client, http.MethodPost, management+"/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01", header, body, &page); err != nil {
				return nil, err
			}
			all = append(all, page.Data...)
			if skip = page.Skip; skip == "" {
				if page.Truncated == "true" {
					return nil, errPart
				}
				return all, nil
			}
		}
		return nil, errPart
	}, nil
}
