package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PrisaMedia-Public/terraform-provider-openai-access/internal/openaiapi"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	tfresource "github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

const (
	testProjectID = "proj_synthetic"
	testAccountID = "svcacct_synthetic"
	testKeyID     = "key_synthetic"
	testRepo      = "owner/repo"
	testSecret    = "OPENAI_API_KEY"
	testAPIKey    = "sk-FAKE-TEST-SECRET"
)

func TestServiceAccountAPIKeyLifecycle(t *testing.T) {
	api := newFakeOpenAI()
	server := httptest.NewServer(api)
	defer server.Close()
	recoveryDir := t.TempDir()
	config := testConfig(server.URL+"/v1", server.URL, recoveryDir, 1250)

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactory(),
		Steps: []tfresource.TestStep{
			{
				Config: config,
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{noSecretPlanCheck{secret: testAPIKey}},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("openaiaccess_service_account_api_key.test", "id", testKeyID),
					tfresource.TestCheckResourceAttr("openaiaccess_service_account_api_key.test", "spend_limit.amount_cents", "1250"),
					tfresource.TestCheckResourceAttr("openaiaccess_service_account_api_key.test", "spend_limit.currency", "USD"),
					tfresource.TestCheckResourceAttr("openaiaccess_service_account_api_key.test", "spend_limit.interval", "month"),
					tfresource.TestCheckResourceAttr("openaiaccess_service_account_api_key.test", "delivery_target.repository", testRepo),
					tfresource.TestCheckResourceAttr("openaiaccess_service_account_api_key.test", "delivery_target.secret_name", testSecret),
					checkRequestCounts(api, 1, 0, 0, 1, 1),
					checkCreateLimit(api, 1250),
					checkStateJSONHasNoSecret(testAPIKey),
					checkEncryptedDeliveryBody(api),
				),
			},
			{
				Config: testConfig(server.URL+"/v1", server.URL, recoveryDir, 2500),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{noSecretPlanCheck{secret: testAPIKey}},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("openaiaccess_service_account_api_key.test", "id", testKeyID),
					tfresource.TestCheckResourceAttr("openaiaccess_service_account_api_key.test", "spend_limit.amount_cents", "2500"),
					checkRequestCounts(api, 1, 0, 1, 1, 1),
					checkStateJSONHasNoSecret(testAPIKey),
				),
			},
		},
	})
	if api.createCount != 1 || api.deleteCount != 1 {
		t.Fatalf("create/delete requests = %d/%d, want 1/1", api.createCount, api.deleteCount)
	}
}

func TestMismatchedCreateLimitRevokesNewKey(t *testing.T) {
	api := newFakeOpenAI()
	api.mismatchLimit = true
	server := httptest.NewServer(api)
	defer server.Close()

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactory(),
		Steps: []tfresource.TestStep{{
			Config:      testConfig(server.URL+"/v1", server.URL, t.TempDir(), 1250),
			ExpectError: regexp.MustCompile("invalid key response"),
		}},
	})
	if got := api.deleteCount; got != 1 {
		t.Fatalf("delete requests = %d, want one rollback of the new key", got)
	}
	if got := api.deliveryCount; got != 0 {
		t.Fatalf("delivery requests = %d, want none when create response limit mismatches", got)
	}
}

func TestFailedRollbackBlocksRetry(t *testing.T) {
	api := newFakeOpenAI()
	api.mismatchLimit = true
	api.deleteStatus = http.StatusInternalServerError
	server := httptest.NewServer(api)
	defer server.Close()
	config := testConfig(server.URL+"/v1", server.URL, t.TempDir(), 1250)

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
	for _, status := range []int{http.StatusInternalServerError, http.StatusRequestTimeout, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			api := newFakeOpenAI()
			api.createStatus = status
			server := httptest.NewServer(api)
			defer server.Close()
			config := testConfig(server.URL+"/v1", server.URL, t.TempDir(), 1250)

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
		})
	}
}

func TestRejectedCreateCanRetry(t *testing.T) {
	api := newFakeOpenAI()
	api.createStatus = http.StatusForbidden
	server := httptest.NewServer(api)
	defer server.Close()
	config := testConfig(server.URL+"/v1", server.URL, t.TempDir(), 1250)
	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactory(),
		Steps: []tfresource.TestStep{
			{Config: config, ExpectError: regexp.MustCompile("OpenAI API returned HTTP status 403")},
			{Config: config, ExpectError: regexp.MustCompile("OpenAI API returned HTTP status 403")},
		},
	})
	if api.createCount != 2 {
		t.Fatalf("create requests = %d, want 2", api.createCount)
	}
}

func TestSameAccountDifferentDestinationsCanCreateTogether(t *testing.T) {
	api := newFakeOpenAI()
	bothDelivering := make(chan struct{})
	var deliveries atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			if deliveries.Add(1) == 2 {
				close(bothDelivering)
			}
			select {
			case <-bothDelivering:
			case <-r.Context().Done():
				return
			}
		}
		api.ServeHTTP(w, r)
	}))
	defer server.Close()
	config := testConfig(server.URL+"/v1", server.URL, t.TempDir(), 1250) + testResourceConfig("other", "OTHER_SECRET", 1250)
	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactory(),
		Steps: []tfresource.TestStep{{
			Config: config,
			Check:  checkRequestCounts(api, 2, 0, 0, 2, 2),
		}},
	})
}

func TestInvalidSecretNameFailsInPlan(t *testing.T) {
	api := newFakeOpenAI()
	server := httptest.NewServer(api)
	defer server.Close()
	config := testConfig(server.URL+"/v1", server.URL, t.TempDir(), 1250)
	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactory(),
		Steps: []tfresource.TestStep{
			{Config: strings.Replace(config, testSecret, "1invalid", 1), PlanOnly: true, ExpectError: regexp.MustCompile("Invalid delivery_target.secret_name")},
			{Config: strings.Replace(config, testSecret, "gItHuB_secret", 1), PlanOnly: true, ExpectError: regexp.MustCompile("Invalid delivery_target.secret_name")},
		},
	})
	if api.publicKeyCount != 0 || api.createCount != 0 {
		t.Fatal("invalid secret name caused an API request")
	}
}

func TestDeliveryFailureRevokesOnlyNewKey(t *testing.T) {
	api := newFakeOpenAI()
	api.deliveryStatus = http.StatusForbidden
	server := httptest.NewServer(api)
	defer server.Close()

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactory(),
		Steps: []tfresource.TestStep{{
			Config:      testConfig(server.URL+"/v1", server.URL, t.TempDir(), 1250),
			ExpectError: regexp.MustCompile("GitHub secret delivery failed"),
		}},
	})
	if api.createCount != 1 || api.deleteCount != 1 || api.deliveryCount != 1 || api.updateCount != 0 {
		t.Fatalf("create/delete/delivery/update = %d/%d/%d/%d, want 1/1/1/0", api.createCount, api.deleteCount, api.deliveryCount, api.updateCount)
	}
}

func TestPublicKeyValidationFailureSkipsKeyCreation(t *testing.T) {
	api := newFakeOpenAI()
	api.publicKey = "not-base64!"
	server := httptest.NewServer(api)
	defer server.Close()

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactory(),
		Steps: []tfresource.TestStep{{
			Config:      testConfig(server.URL+"/v1", server.URL, t.TempDir(), 1250),
			ExpectError: regexp.MustCompile("Unable to validate GitHub delivery target"),
		}},
	})
	if api.publicKeyCount != 1 || api.createCount != 0 || api.deleteCount != 0 {
		t.Fatalf("public-key/create/delete = %d/%d/%d, want 1/0/0", api.publicKeyCount, api.createCount, api.deleteCount)
	}
}

func TestCreateDiagnosticsDoNotLeakSecret(t *testing.T) {
	api := newFakeOpenAI()
	api.mismatchLimit = true
	server := httptest.NewServer(api)
	defer server.Close()

	r := newServiceAccountAPIKeyResource().(*serviceAccountAPIKeyResource)
	r.client = openaiapi.NewClient(server.URL+"/v1", "sk-admin-synthetic", server.Client())
	r.client.ConfigureGitHub(server.URL, "ghs-synthetic")
	r.recoveryDir = t.TempDir()

	ctx := context.Background()
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	plan := tfsdk.Plan{Schema: schemaResp.Schema}
	if diags := plan.Set(ctx, &apiKeyModel{
		ProjectID:        types.StringValue(testProjectID),
		ServiceAccountID: types.StringValue(testAccountID),
		SpendLimit: &spendLimitModel{
			AmountCents: types.Int64Value(1250),
			Currency:    types.StringValue("USD"),
			Interval:    types.StringValue("month"),
		},
		DeliveryTarget: &deliveryTargetModel{
			Repository: types.StringValue(testRepo),
			SecretName: types.StringValue(testSecret),
		},
	}); diags.HasError() {
		t.Fatalf("set plan: %v", diags)
	}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected create diagnostics")
	}
	if strings.Contains(resp.Diagnostics.Errors()[0].Summary(), testAPIKey) || strings.Contains(resp.Diagnostics.Errors()[0].Detail(), testAPIKey) || strings.Contains(fmt.Sprintf("%v", resp.Diagnostics), testAPIKey) {
		t.Fatalf("create diagnostics leaked secret: %v", resp.Diagnostics)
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
			journalPath := recoveryPath(recoveryDir, testProjectID, testAccountID, testRepo, testSecret)
			tfresource.UnitTest(t, tfresource.TestCase{
				ProtoV6ProviderFactories: testProviderFactory(),
				Steps: []tfresource.TestStep{{
					Config: testConfig(server.URL+"/v1", server.URL, recoveryDir, 1250),
					Check: func(*terraform.State) error {
						if existing, err := readRecovery(journalPath); err != nil {
							return err
						} else if existing != nil {
							if err := clearRecovery(journalPath, existing.OperationID); err != nil {
								return err
							}
						}
						record, path, err := reserveRecovery(recoveryDir, testProjectID, testAccountID, testRepo, testSecret, 1250)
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

func TestDeleteNotFoundClearsMatchingRecoveryRecord(t *testing.T) {
	api := newFakeOpenAI()
	api.deleteStatus = http.StatusNotFound
	server := httptest.NewServer(api)
	defer server.Close()
	recoveryDir := t.TempDir()
	journalPath := recoveryPath(recoveryDir, testProjectID, testAccountID, testRepo, testSecret)
	record, path, err := reserveRecovery(recoveryDir, testProjectID, testAccountID, testRepo, testSecret, 1250)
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
		t.Fatalf("matching recovery record remains after DELETE 404: %v", err)
	}
	if api.getCount != 0 || api.deleteCount != 1 {
		t.Fatalf("GET/DELETE requests = %d/%d, want 0/1", api.getCount, api.deleteCount)
	}
}

func TestDeleteWarnsWhenRecoveryCleanupFails(t *testing.T) {
	api := newFakeOpenAI()
	server := httptest.NewServer(api)
	defer server.Close()
	recoveryDir := t.TempDir()
	journalPath := recoveryPath(recoveryDir, testProjectID, testAccountID, testRepo, testSecret)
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
		SpendLimit: &spendLimitModel{
			AmountCents: types.Int64Value(1250),
			Currency:    types.StringValue("USD"),
			Interval:    types.StringValue("month"),
		},
		DeliveryTarget: &deliveryTargetModel{
			Repository: types.StringValue(testRepo),
			SecretName: types.StringValue(testSecret),
		},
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
	config := testConfig(server.URL+"/v1", server.URL, recoveryDir, 1250)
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
					record, path, err := reserveRecovery(recoveryDir, testProjectID, testAccountID, testRepo, testSecret, 1250)
					if err != nil {
						recoverySeedErr = err
						return
					}
					recoverySeedErr = setRecoveryKeyID(path, record, testKeyID)
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					checkRequestCounts(api, 2, 0, 0, 2, 2),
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
			config := testConfig(server.URL+"/v1", server.URL, t.TempDir(), 1250)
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
							tfresource.TestCheckResourceAttr("openaiaccess_service_account_api_key.test", "spend_limit.amount_cents", "1250"),
							checkRequestCounts(api, 1, 0, 1, 1, 1),
						),
					},
				},
			})
		})
	}
}

func TestRemoteLimitStateSentinel(t *testing.T) {
	for _, test := range []struct {
		name         string
		limit        *openaiapi.SpendLimit
		wantAmount   int64
		wantCurrency string
		wantInterval string
	}{
		{name: "missing", wantCurrency: "USD", wantInterval: "month"},
		{name: "unsupported currency", limit: &openaiapi.SpendLimit{ThresholdAmount: 1250, Currency: "EUR", Interval: "month"}, wantCurrency: "USD", wantInterval: "month"},
		{name: "unsupported interval", limit: &openaiapi.SpendLimit{ThresholdAmount: 1250, Currency: "USD", Interval: "day"}, wantCurrency: "USD", wantInterval: "month"},
		{name: "non-positive amount", limit: &openaiapi.SpendLimit{ThresholdAmount: 0, Currency: "USD", Interval: "month"}, wantCurrency: "USD", wantInterval: "month"},
		{name: "valid changed amount", limit: &openaiapi.SpendLimit{ThresholdAmount: 500, Currency: "USD", Interval: "month"}, wantAmount: 500, wantCurrency: "USD", wantInterval: "month"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := remoteLimitStateValue(test.limit)
			if got.AmountCents.ValueInt64() != test.wantAmount || got.Currency.ValueString() != test.wantCurrency || got.Interval.ValueString() != test.wantInterval {
				t.Fatalf("remoteLimitStateValue(%#v) = %#v, want amount/currency/interval %d/%s/%s", test.limit, got, test.wantAmount, test.wantCurrency, test.wantInterval)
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
		SpendLimit: &spendLimitModel{
			AmountCents: types.Int64Value(1250),
			Currency:    types.StringValue("USD"),
			Interval:    types.StringValue("month"),
		},
		DeliveryTarget: &deliveryTargetModel{
			Repository: types.StringValue(testRepo),
			SecretName: types.StringValue(testSecret),
		},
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
	if got.SpendLimit.AmountCents.ValueInt64() != 0 {
		t.Fatalf("spend_limit.amount_cents = %d, want zero sentinel", got.SpendLimit.AmountCents.ValueInt64())
	}
}

func checkRequestCounts(api *fakeOpenAI, creates, deletes, updates, publicKeys, deliveries int) tfresource.TestCheckFunc {
	return func(*terraform.State) error {
		if api.createCount != creates || api.deleteCount != deletes || api.updateCount != updates || api.publicKeyCount != publicKeys || api.deliveryCount != deliveries {
			return fmt.Errorf("create/delete/update/public-key/delivery requests = %d/%d/%d/%d/%d, want %d/%d/%d/%d/%d", api.createCount, api.deleteCount, api.updateCount, api.publicKeyCount, api.deliveryCount, creates, deletes, updates, publicKeys, deliveries)
		}
		return nil
	}
}

func checkStateJSONHasNoSecret(secret string) tfresource.TestCheckFunc {
	return func(state *terraform.State) error {
		raw, err := json.Marshal(state)
		if err != nil {
			return err
		}
		if strings.Contains(string(raw), secret) {
			return fmt.Errorf("terraform state leaked secret %q", secret)
		}
		return nil
	}
}

func checkEncryptedDeliveryBody(api *fakeOpenAI) tfresource.TestCheckFunc {
	return func(*terraform.State) error {
		if api.lastEncryptedPut == nil {
			return fmt.Errorf("missing GitHub delivery payload")
		}
		encryptedValue, _ := api.lastEncryptedPut["encrypted_value"].(string)
		if encryptedValue == "" {
			return fmt.Errorf("missing encrypted_value in GitHub delivery payload")
		}
		if strings.Contains(encryptedValue, testAPIKey) {
			return fmt.Errorf("GitHub delivery payload contains plaintext secret")
		}
		return nil
	}
}

func checkCreateLimit(api *fakeOpenAI, amount int64) tfresource.TestCheckFunc {
	return func(*terraform.State) error {
		if api.lastCreateBody.Amount != amount || api.lastCreateBody.Currency != "USD" || api.lastCreateBody.Interval != "month" {
			return fmt.Errorf("create spend_limit request = %d/%s/%s, want %d/USD/month", api.lastCreateBody.Amount, api.lastCreateBody.Currency, api.lastCreateBody.Interval, amount)
		}
		return nil
	}
}

type noSecretPlanCheck struct{ secret string }

func (c noSecretPlanCheck) CheckPlan(_ context.Context, req plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	raw, err := json.Marshal(req.Plan)
	if err != nil {
		resp.Error = err
		return
	}
	if strings.Contains(string(raw), c.secret) {
		resp.Error = fmt.Errorf("plan leaked secret %q", c.secret)
	}
}

func testProviderFactory() map[string]func() (tfprotov6.ProviderServer, error) {
	return map[string]func() (tfprotov6.ProviderServer, error){
		"openaiaccess": providerserver.NewProtocol6WithError(New("test")),
	}
}

func testConfig(baseURL, githubBaseURL, recoveryDir string, cents int64) string {
	return fmt.Sprintf(`
provider "openaiaccess" {
  admin_api_key   = "sk-admin-synthetic"
  github_token    = "ghs-synthetic"
  base_url        = %q
  github_base_url = %q
  recovery_dir    = %q
}
`, baseURL, githubBaseURL, recoveryDir) + testResourceConfig("test", testSecret, cents)
}

func testResourceConfig(name, secret string, cents int64) string {
	return fmt.Sprintf(`
resource "openaiaccess_service_account_api_key" %q {
  project_id         = %q
  service_account_id = %q
  spend_limit = {
    amount_cents = %d
    currency     = "USD"
    interval     = "month"
  }
  delivery_target = {
    repository = %q
    secret_name = %q
  }
}
`, name, testProjectID, testAccountID, cents, testRepo, secret)
}

type fakeOpenAI struct {
	mu               sync.Mutex
	limit            int64
	createCount      int
	getCount         int
	deleteCount      int
	updateCount      int
	publicKeyCount   int
	deliveryCount    int
	createStatus     int
	deleteStatus     int
	publicKey        string
	deliveryStatus   int
	mismatchLimit    bool
	missing          bool
	status           string
	currency         string
	interval         string
	missingLimit     bool
	lastEncryptedPut map[string]any
	lastCreateBody   struct {
		Amount   int64
		Currency string
		Interval string
	}
}

func newFakeOpenAI() *fakeOpenAI {
	return &fakeOpenAI{limit: 1250}
}

func (f *fakeOpenAI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	keyPath := "/v1/organization/projects/" + testProjectID + "/api_keys/" + testKeyID
	isKeyPath := r.URL.Path == keyPath || r.URL.Path == keyPath+"_2"
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/repos/owner/repo/actions/secrets/public-key":
		f.publicKeyCount++
		key := f.publicKey
		if key == "" {
			key = "W11jhsfNfzn2h6A0E4j64UR7YBY2NU4f0NfH9li6Mm4="
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"key_id": "kid_synthetic",
			"key":    key,
		})
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/repos/owner/repo/actions/secrets/"):
		f.deliveryCount++
		if f.deliveryStatus != 0 {
			w.WriteHeader(f.deliveryStatus)
			return
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if strings.Contains(fmt.Sprintf("%v", payload), testAPIKey) {
			http.Error(w, "plaintext leaked", http.StatusBadRequest)
			return
		}
		f.lastEncryptedPut = payload
		w.WriteHeader(http.StatusCreated)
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
		f.lastCreateBody.Amount = request.Limit.ThresholdAmount
		f.lastCreateBody.Currency = request.Limit.Currency
		f.lastCreateBody.Interval = request.Limit.Interval
		if f.mismatchLimit {
			f.limit--
		}
		keyID := testKeyID
		if f.createCount == 2 {
			keyID += "_2"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    keyID,
			"value": testAPIKey,
			"spend_limit": map[string]any{
				"threshold_amount": f.limit,
				"currency":         request.Limit.Currency,
				"interval":         request.Limit.Interval,
			},
		})
	case r.Method == http.MethodGet && isKeyPath:
		f.getCount++
		if f.missing {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		metadata := f.keyMetadata()
		metadata["id"] = testKeyID + strings.TrimPrefix(r.URL.Path, keyPath)
		_ = json.NewEncoder(w).Encode(metadata)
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
	case r.Method == http.MethodDelete && isKeyPath:
		f.deleteCount++
		if f.deleteStatus != 0 {
			w.WriteHeader(f.deleteStatus)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      testKeyID + strings.TrimPrefix(r.URL.Path, keyPath),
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
