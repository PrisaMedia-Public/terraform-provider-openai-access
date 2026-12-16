package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	tfresource "github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/vmvarela/terraform-provider-openai-access/internal/openaiapi"
)

const (
	testProjectID = "proj_synthetic"
	testAccountID = "svcacct_synthetic"
	testKeyID     = "key_synthetic"
	testAPIKey    = "sk-synthetic-created-value"
)

func TestServiceAccountAPIKeyLifecycle(t *testing.T) {
	api := newFakeOpenAI()
	server := httptest.NewServer(api)
	defer server.Close()
	recoveryDir := t.TempDir()
	journalPath := recoveryPath(recoveryDir, testProjectID, testAccountID)
	var recoverySeedErr error
	config := testConfig(server.URL+"/v1", recoveryDir, 1250)

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactory(),
		Steps: []tfresource.TestStep{
			{
				Config: config,
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("openaiaccess_service_account_api_key.test", "id", testKeyID),
					tfresource.TestCheckResourceAttr("openaiaccess_service_account_api_key.test", "api_key", testAPIKey),
					tfresource.TestCheckResourceAttr("openaiaccess_service_account_api_key.test", "spend_limit", "1250"),
					checkRequestCounts(api, 1, 0, 0),
				),
			},
			{
				Config: testConfig(server.URL+"/v1", recoveryDir, 2500),
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("openaiaccess_service_account_api_key.test", "api_key", testAPIKey),
					tfresource.TestCheckResourceAttr("openaiaccess_service_account_api_key.test", "id", testKeyID),
					tfresource.TestCheckResourceAttr("openaiaccess_service_account_api_key.test", "spend_limit", "2500"),
					checkRequestCounts(api, 1, 0, 1),
				),
			},
			{
				ResourceName:            "openaiaccess_service_account_api_key.test",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"api_key"},
				ImportStateId:           testProjectID + "/" + testAccountID + "/" + testKeyID,
				PreConfig: func() {
					record, path, err := reserveRecovery(recoveryDir, testProjectID, testAccountID, 1250)
					if err != nil {
						recoverySeedErr = err
						return
					}
					recoverySeedErr = setRecoveryKeyID(path, record, testKeyID)
				},
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					if recoverySeedErr != nil {
						return recoverySeedErr
					}
					if len(states) != 1 {
						return fmt.Errorf("imported instances = %d, want 1", len(states))
					}
					if value := states[0].Attributes["api_key"]; value != "" {
						return fmt.Errorf("imported api_key = %q, want absent or empty", value)
					}
					if _, err := os.Stat(journalPath); err != nil {
						return fmt.Errorf("active imported key cleared its recovery record: %w", err)
					}
					return nil
				},
			},
		},
	})
}

func TestMismatchedCreateLimitRevokesNewKey(t *testing.T) {
	api := newFakeOpenAI()
	api.mismatchLimit = true
	server := httptest.NewServer(api)
	defer server.Close()

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactory(),
		Steps: []tfresource.TestStep{{
			Config:      testConfig(server.URL+"/v1", t.TempDir(), 1250),
			ExpectError: regexp.MustCompile("invalid key response"),
		}},
	})
	if got := api.deleteCount; got != 1 {
		t.Fatalf("delete requests = %d, want one rollback of the new key", got)
	}
}

func TestFailedRollbackBlocksRetry(t *testing.T) {
	api := newFakeOpenAI()
	api.mismatchLimit = true
	api.deleteStatus = http.StatusInternalServerError
	server := httptest.NewServer(api)
	defer server.Close()
	config := testConfig(server.URL+"/v1", t.TempDir(), 1250)

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactory(),
		Steps: []tfresource.TestStep{
			{Config: config, ExpectError: regexp.MustCompile("invalid key response")},
			{Config: config, ExpectError: regexp.MustCompile("creation blocked")},
		},
	})
	if api.createCount != 1 || api.deleteCount != 1 {
		t.Fatalf("create/delete requests = %d/%d, want one create and one failed rollback", api.createCount, api.deleteCount)
	}
}

func TestUncertainCreateBlocksRetry(t *testing.T) {
	api := newFakeOpenAI()
	api.createStatus = http.StatusInternalServerError
	server := httptest.NewServer(api)
	defer server.Close()
	recoveryDir := t.TempDir()
	config := testConfig(server.URL+"/v1", recoveryDir, 1250)

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactory(),
		Steps: []tfresource.TestStep{
			{Config: config, ExpectError: regexp.MustCompile("outcome is unresolved")},
			{Config: config, ExpectError: regexp.MustCompile("creation blocked")},
		},
	})
	if got := api.createCount; got != 1 {
		t.Fatalf("create requests = %d, want only one after uncertain outcome", got)
	}
}

func TestDeleteClearsOnlyMatchingRecoveryRecord(t *testing.T) {
	for _, test := range []struct {
		name       string
		status     int
		recordKey  string
		wantRetain bool
	}{
		{name: "success", recordKey: testKeyID},
		{name: "not found", status: http.StatusNotFound, recordKey: testKeyID},
		{name: "different key", recordKey: "key_other", wantRetain: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			api := newFakeOpenAI()
			api.deleteStatus = test.status
			server := httptest.NewServer(api)
			defer server.Close()
			recoveryDir := t.TempDir()
			journalPath := recoveryPath(recoveryDir, testProjectID, testAccountID)
			tfresource.UnitTest(t, tfresource.TestCase{
				ProtoV6ProviderFactories: testProviderFactory(),
				Steps: []tfresource.TestStep{{
					Config: testConfig(server.URL+"/v1", recoveryDir, 1250),
					Check: func(*terraform.State) error {
						if existing, err := readRecovery(journalPath); err != nil {
							return err
						} else if existing != nil {
							if err := clearRecovery(journalPath, existing.OperationID); err != nil {
								return err
							}
						}
						record, path, err := reserveRecovery(recoveryDir, testProjectID, testAccountID, 1250)
						if err != nil {
							return err
						}
						return setRecoveryKeyID(path, record, test.recordKey)
					},
				}},
			})
			_, err := os.Stat(journalPath)
			if test.wantRetain && err != nil {
				t.Fatalf("recovery record removed for a different key: %v", err)
			}
			if !test.wantRetain && !os.IsNotExist(err) {
				t.Fatalf("recovery record remains after confirmed removal: %v", err)
			}
			if api.deleteCount != 1 {
				t.Fatalf("delete requests = %d, want one", api.deleteCount)
			}
		})
	}
}

func TestDeleteGetNotFoundClearsMatchingRecoveryRecord(t *testing.T) {
	api := newFakeOpenAI()
	api.missing = true
	server := httptest.NewServer(api)
	defer server.Close()
	recoveryDir := t.TempDir()
	journalPath := recoveryPath(recoveryDir, testProjectID, testAccountID)
	record, path, err := reserveRecovery(recoveryDir, testProjectID, testAccountID, 1250)
	if err != nil {
		t.Fatal(err)
	}
	if err := setRecoveryKeyID(path, record, testKeyID); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	r := newServiceAccountAPIKeyResource().(*serviceAccountAPIKeyResource)
	r.client = openaiapi.NewClient(server.URL+"/v1", "sk-admin-synthetic", server.Client())
	r.recoveryDir = recoveryDir
	state := testAPIKeyState(t, r)
	resp := &resource.DeleteResponse{State: state}
	r.Delete(ctx, resource.DeleteRequest{State: state}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("delete diagnostics: %v", resp.Diagnostics)
	}
	if _, err := os.Stat(journalPath); !os.IsNotExist(err) {
		t.Fatalf("matching recovery record remains after GET 404: %v", err)
	}
	if api.deleteCount != 0 {
		t.Fatalf("DELETE requests = %d, want none after GET 404", api.deleteCount)
	}
}

func TestDeleteWarnsWhenRecoveryCleanupFails(t *testing.T) {
	api := newFakeOpenAI()
	server := httptest.NewServer(api)
	defer server.Close()
	recoveryDir := t.TempDir()
	journalPath := recoveryPath(recoveryDir, testProjectID, testAccountID)
	if err := os.WriteFile(journalPath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}

	r := newServiceAccountAPIKeyResource().(*serviceAccountAPIKeyResource)
	r.client = openaiapi.NewClient(server.URL+"/v1", "sk-admin-synthetic", server.Client())
	r.recoveryDir = recoveryDir
	state := testAPIKeyState(t, r)
	resp := &resource.DeleteResponse{State: state}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, resp)
	if resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 1 {
		t.Fatalf("delete diagnostics = %v, want one warning and no errors", resp.Diagnostics)
	}
	if api.deleteCount != 1 {
		t.Fatalf("DELETE requests = %d, want confirmed remote removal", api.deleteCount)
	}
}

func testAPIKeyState(t *testing.T, r *serviceAccountAPIKeyResource) tfsdk.State {
	t.Helper()
	ctx := context.Background()
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	state := tfsdk.State{Schema: schemaResp.Schema}
	diags := state.Set(ctx, &apiKeyModel{
		ID:               types.StringValue(testKeyID),
		ProjectID:        types.StringValue(testProjectID),
		ServiceAccountID: types.StringValue(testAccountID),
		SpendLimit:       types.Int64Value(1250),
		APIKey:           types.StringNull(),
	})
	if diags.HasError() {
		t.Fatalf("set test state: %v", diags)
	}
	return state
}

func TestInactiveKeyIsRemovedFromState(t *testing.T) {
	api := newFakeOpenAI()
	server := httptest.NewServer(api)
	defer server.Close()
	recoveryDir := t.TempDir()
	config := testConfig(server.URL+"/v1", recoveryDir, 1250)
	var recoverySeedErr error

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactory(),
		Steps: []tfresource.TestStep{
			{Config: config},
			{
				Config:             config,
				ExpectNonEmptyPlan: true,
				PreConfig: func() {
					api.status = "inactive"
					record, path, err := reserveRecovery(recoveryDir, testProjectID, testAccountID, 1250)
					if err != nil {
						recoverySeedErr = err
						return
					}
					recoverySeedErr = setRecoveryKeyID(path, record, testKeyID)
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					checkRequestCounts(api, 2, 0, 0),
					func(*terraform.State) error { return recoverySeedErr },
				),
			},
		},
	})
}

func TestUnsupportedRemoteLimitIsRestoredInPlace(t *testing.T) {
	for _, test := range []struct {
		name     string
		currency string
		interval string
	}{
		{name: "unsupported currency", currency: "EUR"},
		{name: "unsupported interval", interval: "day"},
	} {
		t.Run(test.name, func(t *testing.T) {
			api := newFakeOpenAI()
			server := httptest.NewServer(api)
			defer server.Close()
			config := testConfig(server.URL+"/v1", t.TempDir(), 1250)
			tfresource.UnitTest(t, tfresource.TestCase{
				ProtoV6ProviderFactories: testProviderFactory(),
				Steps: []tfresource.TestStep{
					{Config: config},
					{
						Config: config,
						PreConfig: func() {
							api.currency = test.currency
							api.interval = test.interval
						},
						Check: tfresource.ComposeAggregateTestCheckFunc(
							tfresource.TestCheckResourceAttr("openaiaccess_service_account_api_key.test", "spend_limit", "1250"),
							checkRequestCounts(api, 1, 0, 1),
						),
					},
				},
			})
		})
	}
}

func TestRemoteLimitStateSentinel(t *testing.T) {
	for _, test := range []struct {
		name  string
		limit *openaiapi.SpendLimit
		want  int64
	}{
		{name: "missing"},
		{name: "unsupported currency", limit: &openaiapi.SpendLimit{ThresholdAmount: 1250, Currency: "EUR", Interval: "month"}},
		{name: "unsupported interval", limit: &openaiapi.SpendLimit{ThresholdAmount: 1250, Currency: "USD", Interval: "day"}},
		{name: "non-positive amount", limit: &openaiapi.SpendLimit{ThresholdAmount: 0, Currency: "USD", Interval: "month"}},
		{name: "valid changed amount", limit: &openaiapi.SpendLimit{ThresholdAmount: 500, Currency: "USD", Interval: "month"}, want: 500},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := remoteLimitStateValue(test.limit); got != test.want {
				t.Fatalf("remoteLimitStateValue(%#v) = %d, want %d", test.limit, got, test.want)
			}
		})
	}
}

func TestReadMissingLimitStoresZero(t *testing.T) {
	api := newFakeOpenAI()
	api.missingLimit = true
	server := httptest.NewServer(api)
	defer server.Close()

	ctx := context.Background()
	r := newServiceAccountAPIKeyResource().(*serviceAccountAPIKeyResource)
	r.client = openaiapi.NewClient(server.URL+"/v1", "sk-admin-synthetic", server.Client())
	r.recoveryDir = t.TempDir()
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	state := tfsdk.State{Schema: schemaResp.Schema}
	diags := state.Set(ctx, &apiKeyModel{
		ID:               types.StringValue(testKeyID),
		ProjectID:        types.StringValue(testProjectID),
		ServiceAccountID: types.StringValue(testAccountID),
		SpendLimit:       types.Int64Value(1250),
		APIKey:           types.StringNull(),
	})
	if diags.HasError() {
		t.Fatalf("set read state: %v", diags)
	}
	resp := &resource.ReadResponse{State: state}
	r.Read(ctx, resource.ReadRequest{State: state}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("read diagnostics: %v", resp.Diagnostics)
	}
	var got apiKeyModel
	if diags := resp.State.Get(ctx, &got); diags.HasError() {
		t.Fatalf("get read state: %v", diags)
	}
	if got.SpendLimit.ValueInt64() != 0 {
		t.Fatalf("spend_limit = %d, want zero sentinel", got.SpendLimit.ValueInt64())
	}
}

func checkRequestCounts(api *fakeOpenAI, creates, deletes, updates int) tfresource.TestCheckFunc {
	return func(*terraform.State) error {
		if api.createCount != creates || api.deleteCount != deletes || api.updateCount != updates {
			return fmt.Errorf("create/delete/update requests = %d/%d/%d, want %d/%d/%d", api.createCount, api.deleteCount, api.updateCount, creates, deletes, updates)
		}
		return nil
	}
}

func testProviderFactory() map[string]func() (tfprotov6.ProviderServer, error) {
	return map[string]func() (tfprotov6.ProviderServer, error){
		"openaiaccess": providerserver.NewProtocol6WithError(New("test")),
	}
}

func testConfig(baseURL, recoveryDir string, cents int64) string {
	return fmt.Sprintf(`
provider "openaiaccess" {
  admin_api_key = "sk-admin-synthetic"
  base_url      = %q
  recovery_dir  = %q
}

resource "openaiaccess_service_account_api_key" "test" {
  project_id        = %q
  service_account_id = %q
  spend_limit       = %d
}
`, baseURL, recoveryDir, testProjectID, testAccountID, cents)
}

type fakeOpenAI struct {
	mu            sync.Mutex
	limit         int64
	createCount   int
	deleteCount   int
	updateCount   int
	createStatus  int
	deleteStatus  int
	mismatchLimit bool
	missing       bool
	status        string
	currency      string
	interval      string
	missingLimit  bool
}

func newFakeOpenAI() *fakeOpenAI {
	return &fakeOpenAI{limit: 1250}
}

func (f *fakeOpenAI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/organization/projects/"+testProjectID+"/service_accounts/"+testAccountID+"/api_keys":
		f.createCount++
		if f.createStatus != 0 {
			w.WriteHeader(f.createStatus)
			_, _ = w.Write([]byte(`{"error":"synthetic"} `))
			return
		}
		var request struct {
			Limit struct {
				ThresholdAmount int64  `json:"threshold_amount"`
				Currency        string `json:"currency"`
				Interval        string `json:"interval"`
			} `json:"spend_limit"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		f.limit = request.Limit.ThresholdAmount
		if f.mismatchLimit {
			f.limit--
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    testKeyID,
			"value": testAPIKey,
			"spend_limit": map[string]any{
				"threshold_amount": f.limit,
				"currency":         request.Limit.Currency,
				"interval":         request.Limit.Interval,
			},
		})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/organization/projects/"+testProjectID+"/api_keys/"+testKeyID:
		if f.missing {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(f.keyMetadata())
	case r.Method == http.MethodPost && r.URL.Path == "/v1/organization/projects/"+testProjectID+"/api_keys/"+testKeyID:
		var request struct {
			SpendLimit struct {
				ThresholdAmount int64 `json:"threshold_amount"`
			} `json:"spend_limit"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		f.limit = request.SpendLimit.ThresholdAmount
		f.updateCount++
		f.currency = "USD"
		f.interval = "month"
		_ = json.NewEncoder(w).Encode(f.keyMetadata())
	case r.Method == http.MethodDelete && r.URL.Path == "/v1/organization/projects/"+testProjectID+"/api_keys/"+testKeyID:
		f.deleteCount++
		if f.deleteStatus != 0 {
			w.WriteHeader(f.deleteStatus)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      testKeyID,
			"deleted": true,
			"object":  "organization.project.api_key.deleted",
		})
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeOpenAI) keyMetadata() map[string]any {
	metadata := map[string]any{
		"id":     testKeyID,
		"status": f.statusValue(),
		"owner": map[string]any{
			"type":            "service_account",
			"service_account": map[string]any{"id": testAccountID},
		},
	}
	currency, interval := f.currency, f.interval
	if currency == "" {
		currency = "USD"
	}
	if interval == "" {
		interval = "month"
	}
	if !f.missingLimit {
		metadata["spend_limit"] = map[string]any{
			"threshold_amount": f.limit,
			"currency":         currency,
			"interval":         interval,
		}
	}
	return metadata
}

func (f *fakeOpenAI) statusValue() string {
	if f.status == "" {
		return "active"
	}
	return f.status
}
