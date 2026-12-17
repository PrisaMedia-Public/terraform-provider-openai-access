package openaiapi

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

const fakeAdminKey = "sk-admin-synthetic-token"

func TestCreateServiceAccountKey(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		assertRequest(t, r, http.MethodPost, "/v1/organization/projects/project-1/service_accounts/account-1/api_keys")
		if r.URL.RawQuery != "" {
			t.Errorf("unexpected query: %s", r.URL.RawQuery)
		}
		body := decodeBody(t, r)
		if got, want := body, `{"spend_limit":{"currency":"USD","interval":"month","threshold_amount":1250}}`; got != want {
			t.Errorf("request body = %s, want %s", got, want)
		}
		_, _ = fmt.Fprint(w, `{"id":"key-1","value":"sk-synthetic-created-key","spend_limit":{"threshold_amount":1250,"currency":"USD","interval":"month"}}`)
	}))
	defer server.Close()

	created, err := NewClient(server.URL+"/v1/", fakeAdminKey, server.Client()).
		CreateServiceAccountKey(context.Background(), "project-1", "account-1", 1250)
	if err != nil {
		t.Fatal(err)
	}
	if created.ID != "key-1" || created.Value != "sk-synthetic-created-key" {
		t.Fatalf("created key = %#v", created)
	}
	assertSpendLimit(t, created.SpendLimit, 1250)
}

func TestCreateServiceAccountKeyAllowsMissingSpendLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"id":"key-1","value":"sk-synthetic-created-key","spend_limit":null}`)
	}))
	defer server.Close()

	created, err := NewClient(server.URL, fakeAdminKey, server.Client()).
		CreateServiceAccountKey(context.Background(), "project", "account", 1)
	if err != nil {
		t.Fatal(err)
	}
	if created.SpendLimit != nil {
		t.Fatalf("spend limit = %#v, want nil", created.SpendLimit)
	}
}

func TestGetProjectKeyIncludesDisabledAndDecodesMetadata(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		assertRequest(t, r, http.MethodGet, "/v1/organization/projects/project-1/api_keys/key-1")
		if got, want := r.URL.Query().Get("include_disabled"), "true"; got != want {
			t.Errorf("include_disabled = %q, want %q", got, want)
		}
		_, _ = fmt.Fprint(w, `{"id":"key-1","status":"active","owner":{"type":"service_account","service_account":{"id":"account-1"}},"spend_limit":{"threshold_amount":900,"currency":"USD","interval":"month"}}`)
	}))
	defer server.Close()

	metadata, err := NewClient(server.URL+"/v1", fakeAdminKey, server.Client()).
		GetProjectKey(context.Background(), "project-1", "key-1")
	if err != nil {
		t.Fatal(err)
	}
	if metadata.ID != "key-1" || metadata.OwnerID != "account-1" ||
		metadata.OwnerType != "service_account" || metadata.Status != "active" {
		t.Fatalf("metadata = %#v", metadata)
	}
	assertSpendLimit(t, metadata.SpendLimit, 900)
}

func TestGetProjectKeyAllowsMissingSpendLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"id":"key-1","status":"inactive","owner":{"id":"account-1","type":"service_account"}}`)
	}))
	defer server.Close()

	metadata, err := NewClient(server.URL, fakeAdminKey, server.Client()).
		GetProjectKey(context.Background(), "project", "key")
	if err != nil {
		t.Fatal(err)
	}
	if metadata.SpendLimit != nil {
		t.Fatalf("spend limit = %#v, want nil", metadata.SpendLimit)
	}
}

func TestUpdateProjectKeyLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		assertRequest(t, r, http.MethodPost, "/v1/organization/projects/project-1/api_keys/key-1")
		body := decodeBody(t, r)
		if got, want := body, `{"spend_limit":{"currency":"USD","interval":"month","threshold_amount":2500}}`; got != want {
			t.Errorf("request body = %s, want %s", got, want)
		}
		_, _ = fmt.Fprint(w, `{"id":"key-1","status":"active","owner":{"id":"account-1","type":"service_account"}}`)
	}))
	defer server.Close()

	metadata, err := NewClient(server.URL+"/v1", fakeAdminKey, server.Client()).
		UpdateProjectKeyLimit(context.Background(), "project-1", "key-1", 2500)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.ID != "key-1" || metadata.SpendLimit != nil {
		t.Fatalf("metadata = %#v", metadata)
	}
}

func TestDeleteProjectKey(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		assertRequest(t, r, http.MethodDelete, "/v1/organization/projects/project-1/api_keys/key-1")
		_, _ = fmt.Fprint(w, `{"id":"key-1","deleted":true,"object":"organization.project.api_key.deleted"}`)
	}))
	defer server.Close()

	if err := NewClient(server.URL+"/v1", fakeAdminKey, server.Client()).
		DeleteProjectKey(context.Background(), "project-1", "key-1"); err != nil {
		t.Fatal(err)
	}
}

func TestGetGitHubRepoPublicKey(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		assertGitHubRequest(t, r, http.MethodGet, "/repos/owner/repo/actions/secrets/public-key")
		_, _ = fmt.Fprint(w, `{"key_id":"kid-1","key":"W11jhsfNfzn2h6A0E4j64UR7YBY2NU4f0NfH9li6Mm4="}`)
	}))
	defer server.Close()

	c := NewClient("https://example.invalid/v1", fakeAdminKey, server.Client())
	c.ConfigureGitHub(server.URL, "ghs-synthetic-token")
	key, err := c.GetGitHubRepoPublicKey(context.Background(), "owner/repo")
	if err != nil {
		t.Fatal(err)
	}
	if key.KeyID != "kid-1" || key.Key == "" {
		t.Fatalf("public key = %#v", key)
	}
}

func TestDeliverGitHubActionsSecretEncryptsPayload(t *testing.T) {
	_, public, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.StdEncoding.EncodeToString(public[:])
	received := map[string]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		assertGitHubRequest(t, r, http.MethodPut, "/repos/owner/repo/actions/secrets/OPENAI_API_KEY")
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()

	c := NewClient("https://example.invalid/v1", fakeAdminKey, server.Client())
	c.ConfigureGitHub(server.URL, "ghs-synthetic-token")
	err = c.DeliverGitHubActionsSecret(context.Background(),
		GitHubDeliveryTarget{Repository: "owner/repo", SecretName: "OPENAI_API_KEY"},
		GitHubPublicKey{KeyID: "kid-1", Key: publicKey},
		"sk-FAKE-TEST-SECRET")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(received["encrypted_value"], "sk-FAKE-TEST-SECRET") {
		t.Fatalf("encrypted payload leaked plaintext: %#v", received)
	}
	if received["key_id"] != "kid-1" || received["encrypted_value"] == "" {
		t.Fatalf("payload = %#v", received)
	}
}

func TestDeliverGitHubActionsSecretErrors(t *testing.T) {
	t.Run("confirmed failure on status", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		}))
		defer server.Close()
		c := NewClient("https://example.invalid/v1", fakeAdminKey, server.Client())
		c.ConfigureGitHub(server.URL, "ghs-synthetic-token")
		err := c.DeliverGitHubActionsSecret(context.Background(), GitHubDeliveryTarget{Repository: "owner/repo", SecretName: "OPENAI_API_KEY"}, GitHubPublicKey{KeyID: "kid", Key: "W11jhsfNfzn2h6A0E4j64UR7YBY2NU4f0NfH9li6Mm4="}, "sk-FAKE-TEST-SECRET")
		var deliveryErr *DeliveryError
		if !errors.As(err, &deliveryErr) || !deliveryErr.Confirmed() {
			t.Fatalf("error = %#v, want confirmed DeliveryError", err)
		}
	})
	t.Run("unresolved failure on transport", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("transport includes sk-FAKE-TEST-SECRET")
		})}
		c := NewClient("https://example.invalid/v1", fakeAdminKey, client)
		c.ConfigureGitHub("https://api.github.com", "ghs-synthetic-token")
		err := c.DeliverGitHubActionsSecret(context.Background(), GitHubDeliveryTarget{Repository: "owner/repo", SecretName: "OPENAI_API_KEY"}, GitHubPublicKey{KeyID: "kid", Key: "W11jhsfNfzn2h6A0E4j64UR7YBY2NU4f0NfH9li6Mm4="}, "sk-FAKE-TEST-SECRET")
		var deliveryErr *DeliveryError
		if !errors.As(err, &deliveryErr) || deliveryErr.Confirmed() {
			t.Fatalf("error = %#v, want unresolved DeliveryError", err)
		}
		if strings.Contains(err.Error(), "sk-FAKE-TEST-SECRET") {
			t.Fatalf("delivery error leaked secret: %v", err)
		}
	})
}

func TestDeleteProjectKeyRejectsInvalidConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "empty response"},
		{name: "missing confirmation fields", body: `{}`},
		{name: "not deleted", body: `{"id":"key-1","deleted":false}`},
		{name: "mismatched ID with secrets", body: `{"id":"other-key","deleted":true,"value":"sk-synthetic-response-key","message":"` + fakeAdminKey + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				assertRequest(t, r, http.MethodDelete, "/v1/organization/projects/project-1/api_keys/key-1")
				_, _ = fmt.Fprint(w, tc.body)
			}))
			defer server.Close()

			err := NewClient(server.URL+"/v1", fakeAdminKey, server.Client()).
				DeleteProjectKey(context.Background(), "project-1", "key-1")
			if err == nil {
				t.Fatal("expected invalid deletion response error")
			}
			for _, secret := range []string{fakeAdminKey, "sk-synthetic-response-key", "other-key"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error leaked %q: %v", secret, err)
				}
			}
		})
	}
}

func TestDeleteProjectKey404IsAnError(t *testing.T) {
	testSanitizedHTTPError(t, http.MethodDelete, http.StatusNotFound)
}

func TestHTTPErrorDoesNotIncludeResponseSecretsOrAdminKey(t *testing.T) {
	err := doErrorRequest(t, http.StatusInternalServerError)
	for _, secret := range []string{fakeAdminKey, "sk-synthetic-response-key"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error leaked %q: %v", secret, err)
		}
	}
	if !strings.Contains(err.Error(), "500") {
		t.Errorf("error %q does not identify HTTP status", err)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode() != http.StatusInternalServerError {
		t.Errorf("error = %#v, want APIError with status 500", err)
	}
}

func TestAllNonSuccessStatusesAreErrors(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusBadRequest, http.StatusInternalServerError} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			testSanitizedHTTPError(t, http.MethodGet, status)
		})
	}
}

func TestRedirectIsReturnedAsAPIErrorWithoutFollowing(t *testing.T) {
	redirectHits := 0
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		redirectHits++
	}))
	defer redirectTarget.Close()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Location", redirectTarget.URL)
		w.WriteHeader(http.StatusFound)
	}))
	defer server.Close()

	for _, withClient := range []bool{false, true} {
		t.Run(fmt.Sprintf("provided_client_%t", withClient), func(t *testing.T) {
			redirectHits = 0
			var httpClient *http.Client
			if withClient {
				callerRedirects := 0
				httpClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
					callerRedirects++
					return nil
				}}
				defer func() {
					if callerRedirects != 0 || httpClient.CheckRedirect == nil {
						t.Error("NewClient changed or invoked caller CheckRedirect")
					}
				}()
			}
			_, err := NewClient(server.URL, fakeAdminKey, httpClient).
				GetProjectKey(context.Background(), "project", "key")

			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.StatusCode() != http.StatusFound {
				t.Fatalf("error = %#v, want APIError with status 302", err)
			}
			if redirectHits != 0 {
				t.Errorf("redirect target received %d requests, want none", redirectHits)
			}
		})
	}
}

func TestResponseBodyLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"` + strings.Repeat("x", maxResponseBytes) + `"}`))
	}))
	defer server.Close()

	_, err := NewClient(server.URL, fakeAdminKey, server.Client()).
		GetProjectKey(context.Background(), "project", "key")
	if err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("error = %v, want response size limit error", err)
	}
}

func TestInvalidJSONErrorIsSanitized(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"value":"sk-synthetic-invalid-body`)
	}))
	defer server.Close()

	_, err := NewClient(server.URL, fakeAdminKey, server.Client()).
		GetProjectKey(context.Background(), "project", "key")
	if err == nil || err.Error() != "OpenAI API returned invalid JSON" {
		t.Fatalf("error = %v, want sanitized invalid JSON error", err)
	}
}

func TestPathSegmentsAreEscaped(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if got, want := r.URL.EscapedPath(), "/v1/organization/projects/proj%2Fect/api_keys/key%3Fid"; got != want {
			t.Errorf("escaped path = %q, want %q", got, want)
		}
		_, _ = fmt.Fprint(w, `{"id":"key","status":"active"}`)
	}))
	defer server.Close()

	if _, err := NewClient(server.URL+"/v1", fakeAdminKey, server.Client()).
		GetProjectKey(context.Background(), "proj/ect", "key?id"); err != nil {
		t.Fatal(err)
	}
}

func TestTransportErrorIsSanitized(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("transport error includes %s", fakeAdminKey)
	})}
	_, err := NewClient("https://example.invalid", fakeAdminKey, client).
		GetProjectKey(context.Background(), "project", "key")
	if err == nil || err.Error() != "OpenAI API request failed" {
		t.Fatalf("error = %v, want sanitized request error", err)
	}
}

func testSanitizedHTTPError(t *testing.T, method string, status int) {
	t.Helper()
	err := doErrorRequestMethod(t, method, status)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode() != status {
		t.Errorf("error = %#v, want APIError with status %d", err, status)
	}
	for _, secret := range []string{fakeAdminKey, "sk-synthetic-response-key"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error leaked %q: %v", secret, err)
		}
	}
}

func doErrorRequest(t *testing.T, status int) error {
	t.Helper()
	return doErrorRequestMethod(t, http.MethodGet, status)
}

func doErrorRequestMethod(t *testing.T, method string, status int) error {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"message":"token %s and key sk-synthetic-response-key"}`, fakeAdminKey)
	}))
	defer server.Close()

	c := NewClient(server.URL, fakeAdminKey, server.Client())
	if method == http.MethodDelete {
		return c.DeleteProjectKey(context.Background(), "project", "key")
	}
	_, err := c.GetProjectKey(context.Background(), "project", "key")
	if err == nil {
		t.Fatal("expected HTTP status error")
	}
	return err
}

func assertRequest(t *testing.T, r *http.Request, method, path string) {
	t.Helper()
	if r.Method != method {
		t.Errorf("method = %s, want %s", r.Method, method)
	}
	if r.URL.Path != path {
		t.Errorf("path = %s, want %s", r.URL.Path, path)
	}
	if got, want := r.Header.Get("Authorization"), "Bearer "+fakeAdminKey; got != want {
		t.Errorf("Authorization = %q, want bearer token", got)
	}
}

func assertGitHubRequest(t *testing.T, r *http.Request, method, path string) {
	t.Helper()
	if r.Method != method {
		t.Errorf("method = %s, want %s", r.Method, method)
	}
	if r.URL.Path != path {
		t.Errorf("path = %s, want %s", r.URL.Path, path)
	}
	if got, want := r.Header.Get("Authorization"), "Bearer ghs-synthetic-token"; got != want {
		t.Errorf("Authorization = %q, want GitHub bearer token", got)
	}
}

func decodeBody(t *testing.T, r *http.Request) string {
	t.Helper()
	defer r.Body.Close()
	var body any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		t.Fatalf("decode request body: %v", err)
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("encode request body: %v", err)
	}
	return string(encoded)
}

func assertSpendLimit(t *testing.T, got *SpendLimit, amount int64) {
	t.Helper()
	if got == nil || got.ThresholdAmount != amount || got.Currency != "USD" || got.Interval != "month" {
		t.Fatalf("spend limit = %#v, want amount %d USD/month", got, amount)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
