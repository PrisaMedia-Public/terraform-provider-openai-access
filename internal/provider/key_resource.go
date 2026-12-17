package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/PrisaMedia-Public/terraform-provider-openai-access/internal/openaiapi"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type serviceAccountAPIKeyResource struct {
	client      *openaiapi.Client
	recoveryDir string
}

type apiKeyModel struct {
	ID               types.String         `tfsdk:"id"`
	ProjectID        types.String         `tfsdk:"project_id"`
	ServiceAccountID types.String         `tfsdk:"service_account_id"`
	SpendLimit       *spendLimitModel     `tfsdk:"spend_limit"`
	DeliveryTarget   *deliveryTargetModel `tfsdk:"delivery_target"`
}

type spendLimitModel struct {
	AmountCents types.Int64  `tfsdk:"amount_cents"`
	Currency    types.String `tfsdk:"currency"`
	Interval    types.String `tfsdk:"interval"`
}

type deliveryTargetModel struct {
	Repository types.String `tfsdk:"repository"`
	SecretName types.String `tfsdk:"secret_name"`
}

func newServiceAccountAPIKeyResource() resource.Resource {
	return &serviceAccountAPIKeyResource{}
}

func (r *serviceAccountAPIKeyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_service_account_api_key"
}

func (r *serviceAccountAPIKeyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Creates and manages one API key for an existing OpenAI project service account and delivers it directly to a GitHub Actions repository secret.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				Description:   "OpenAI API key identifier.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"project_id": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"service_account_id": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"spend_limit": schema.SingleNestedAttribute{
				Required:    true,
				Description: "Monthly spend limit for the key.",
				Attributes: map[string]schema.Attribute{
					"amount_cents": schema.Int64Attribute{
						Required:    true,
						Description: "Threshold amount in USD cents.",
						Validators:  []validator.Int64{positiveLimitValidator{}},
					},
					"currency": schema.StringAttribute{
						Required:    true,
						Description: "Only USD is supported.",
						Validators:  []validator.String{fixedValueValidator{Expected: "USD", Name: "currency"}},
					},
					"interval": schema.StringAttribute{
						Required:    true,
						Description: "Only month is supported.",
						Validators:  []validator.String{fixedValueValidator{Expected: "month", Name: "interval"}},
					},
				},
			},
			"delivery_target": schema.SingleNestedAttribute{
				Required:    true,
				Description: "Repository-level GitHub Actions secret target for API key delivery.",
				Attributes: map[string]schema.Attribute{
					"repository": schema.StringAttribute{
						Required: true,
						PlanModifiers: []planmodifier.String{
							stringplanmodifier.RequiresReplace(),
						},
						Validators: []validator.String{repositoryValidator{}},
					},
					"secret_name": schema.StringAttribute{
						Required: true,
						PlanModifiers: []planmodifier.String{
							stringplanmodifier.RequiresReplace(),
						},
						Validators: []validator.String{secretNameValidator{}},
					},
				},
			},
		},
	}
}

func (r *serviceAccountAPIKeyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	data, ok := req.ProviderData.(providerData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider configuration", "The provider could not initialize the API key resource.")
		return
	}
	r.client = data.client
	r.recoveryDir = data.recoveryDir
}

func (r *serviceAccountAPIKeyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.client == nil {
		resp.Diagnostics.AddError("Provider not configured", "The OpenAI API key resource is not configured.")
		return
	}
	var data apiKeyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	publicKey, err := r.client.GetGitHubRepoPublicKey(ctx, data.DeliveryTarget.Repository.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Unable to validate GitHub delivery target", "The provider could not fetch the repository Actions public key before issuing a new OpenAI key.")
		return
	}

	record, journalPath, err := reserveRecovery(r.recoveryDir, data.ProjectID.ValueString(), data.ServiceAccountID.ValueString(), data.DeliveryTarget.Repository.ValueString(), data.DeliveryTarget.SecretName.ValueString(), data.SpendLimit.AmountCents.ValueInt64())
	if err != nil {
		if errors.Is(err, errUnresolvedIssuance) {
			resp.Diagnostics.AddError("OpenAI key creation blocked", "An earlier issuance attempt for this service account and delivery target is unresolved. Reconcile the non-secret record in recovery_dir before retrying.")
		} else {
			resp.Diagnostics.AddError("Unable to protect key creation", "The provider could not persist its recovery record, so it did not send a create request.")
		}
		return
	}

	created, err := r.client.CreateServiceAccountKey(ctx, data.ProjectID.ValueString(), data.ServiceAccountID.ValueString(), data.SpendLimit.AmountCents.ValueInt64())
	if err != nil {
		var apiErr *openaiapi.APIError
		if errors.As(err, &apiErr) {
			status := apiErr.StatusCode()
			if status >= 400 && status < 500 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests {
				if err := clearRecovery(journalPath, record.OperationID); err != nil {
					resp.Diagnostics.AddWarning("Could not clear recovery record", orphanedRecovery)
				}
				resp.Diagnostics.AddError("Unable to create OpenAI API key", apiErr.Error())
				return
			}
		}
		resp.Diagnostics.AddError("OpenAI key creation outcome is unresolved", "The create request failed or its outcome could not be confirmed. No key value was stored in the recovery record. Reconcile the attempt before retrying.")
		return
	}
	if created.ID == "" {
		resp.Diagnostics.AddError("OpenAI returned an invalid key response", "The create outcome is unresolved because no key ID was returned. Reconcile the recovery record before retrying.")
		return
	}
	if err := setRecoveryKeyID(journalPath, record, created.ID); err != nil {
		r.rollbackCreatedKey(ctx, data.ProjectID.ValueString(), created.ID, journalPath, record, &resp.Diagnostics)
		resp.Diagnostics.AddError("Unable to protect created key", "The provider could not persist the returned key ID in its recovery record. It attempted to revoke only the newly created key.")
		return
	}

	if created.Value == "" || !matchesLimit(created.SpendLimit, *data.SpendLimit) {
		r.rollbackCreatedKey(ctx, data.ProjectID.ValueString(), created.ID, journalPath, record, &resp.Diagnostics)
		resp.Diagnostics.AddError("OpenAI returned an invalid key response", "The key value or requested spend limit was missing or mismatched. It was not added to Terraform state; the provider attempted to revoke only the newly created key.")
		return
	}
	if err := r.client.DeliverGitHubActionsSecret(ctx, openaiapi.GitHubDeliveryTarget{
		Repository: data.DeliveryTarget.Repository.ValueString(),
		SecretName: data.DeliveryTarget.SecretName.ValueString(),
	}, publicKey, created.Value); err != nil {
		if !errors.Is(err, openaiapi.ErrDeliveryUnresolved) {
			r.rollbackCreatedKey(ctx, data.ProjectID.ValueString(), created.ID, journalPath, record, &resp.Diagnostics)
			resp.Diagnostics.AddError("GitHub secret delivery failed", "The provider confirmed that GitHub did not accept the secret and attempted to revoke only the newly created key.")
			return
		}
		resp.Diagnostics.AddError("GitHub secret delivery outcome is unresolved", "The provider could not confirm whether GitHub accepted the secret. It did not retry, and the non-secret recovery record remains for manual reconciliation.")
		return
	}
	data.ID = types.StringValue(created.ID)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		r.rollbackCreatedKey(ctx, data.ProjectID.ValueString(), created.ID, journalPath, record, &resp.Diagnostics)
		return
	}
	if err := clearRecovery(journalPath, record.OperationID); err != nil {
		resp.Diagnostics.AddWarning("Could not clear recovery record", orphanedRecovery)
	}
}

func (r *serviceAccountAPIKeyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.client == nil {
		resp.Diagnostics.AddError("Provider not configured", "The OpenAI API key resource is not configured.")
		return
	}
	var data apiKeyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() || data.ID.IsNull() || data.ID.ValueString() == "" {
		return
	}
	metadata, err := r.client.GetProjectKey(ctx, data.ProjectID.ValueString(), data.ID.ValueString())
	if isHTTPStatus(err, http.StatusNotFound) {
		resp.State.RemoveResource(ctx)
		if err := clearMatchingRecovery(recoveryPath(r.recoveryDir, data.ProjectID.ValueString(), data.ServiceAccountID.ValueString(), data.DeliveryTarget.Repository.ValueString(), data.DeliveryTarget.SecretName.ValueString()), data.ID.ValueString()); err != nil {
			resp.Diagnostics.AddWarning("Could not clear issuance recovery record", "The key is absent, but its matching recovery record could not be removed.")
		}
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to read OpenAI API key", "The provider could not refresh key metadata.")
		return
	}
	if metadata.ID != data.ID.ValueString() {
		resp.Diagnostics.AddError("OpenAI API key ID mismatch", "The API returned metadata for a different key; no state changes were made.")
		return
	}
	if metadata.OwnerType != "service_account" || metadata.OwnerID != data.ServiceAccountID.ValueString() {
		resp.Diagnostics.AddError("OpenAI API key owner mismatch", "The key does not belong to the configured service account; no remote changes were made.")
		return
	}
	switch metadata.Status {
	case "inactive":
		if err := clearMatchingRecovery(recoveryPath(r.recoveryDir, data.ProjectID.ValueString(), data.ServiceAccountID.ValueString(), data.DeliveryTarget.Repository.ValueString(), data.DeliveryTarget.SecretName.ValueString()), metadata.ID); err != nil {
			resp.Diagnostics.AddWarning("Could not clear issuance recovery record", "The key is inactive, but its matching recovery record could not be removed.")
		}
		resp.State.RemoveResource(ctx)
		return
	case "active":
	default:
		resp.Diagnostics.AddError("Unexpected OpenAI API key status", "The API returned an unsupported key status; no state changes were made.")
		return
	}
	limit := remoteLimitStateValue(metadata.SpendLimit)
	data.SpendLimit = &limit
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *serviceAccountAPIKeyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.client == nil {
		resp.Diagnostics.AddError("Provider not configured", "The OpenAI API key resource is not configured.")
		return
	}
	var data apiKeyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	metadata, err := r.client.UpdateProjectKeyLimit(ctx, data.ProjectID.ValueString(), data.ID.ValueString(), data.SpendLimit.AmountCents.ValueInt64())
	if err != nil {
		resp.Diagnostics.AddError("Unable to update OpenAI API key limit", fmt.Sprintf("The provider could not update the spend limit: %s.", err))
		return
	}
	if metadata.ID != data.ID.ValueString() || metadata.OwnerType != "service_account" || metadata.OwnerID != data.ServiceAccountID.ValueString() {
		resp.Diagnostics.AddError("OpenAI API key owner mismatch", "The key does not belong to the configured service account.")
		return
	}
	if !matchesLimit(metadata.SpendLimit, *data.SpendLimit) {
		resp.Diagnostics.AddError("OpenAI returned an unexpected spend limit", "The key limit was not updated to the requested value.")
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *serviceAccountAPIKeyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.client == nil {
		resp.Diagnostics.AddError("Provider not configured", "The OpenAI API key resource is not configured.")
		return
	}
	var data apiKeyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteProjectKey(ctx, data.ProjectID.ValueString(), data.ID.ValueString()); err != nil && !isHTTPStatus(err, http.StatusNotFound) {
		resp.Diagnostics.AddError("Unable to revoke OpenAI API key", "The provider could not confirm key revocation.")
		return
	}
	if err := clearMatchingRecovery(recoveryPath(r.recoveryDir, data.ProjectID.ValueString(), data.ServiceAccountID.ValueString(), data.DeliveryTarget.Repository.ValueString(), data.DeliveryTarget.SecretName.ValueString()), data.ID.ValueString()); err != nil {
		resp.Diagnostics.AddWarning("Could not clear issuance recovery record", "Key revocation was confirmed, but its matching recovery record could not be removed.")
	}
}

const orphanedRecovery = "The orphaned recovery record blocks new issuance for this destination until it is manually removed after reconciliation."

func (r *serviceAccountAPIKeyResource) rollbackCreatedKey(ctx context.Context, projectID, keyID, journalPath string, record recoveryRecord, diags *diag.Diagnostics) {
	err := r.client.DeleteProjectKey(ctx, projectID, keyID)
	if err != nil && !isHTTPStatus(err, http.StatusNotFound) {
		diags.AddWarning("Could not confirm key revocation", "The newly created key may still exist. Its non-secret recovery record remains; do not retry issuance until it is reconciled.")
		return
	}
	if err := clearRecovery(journalPath, record.OperationID); err != nil {
		diags.AddWarning("Could not clear recovery record", orphanedRecovery)
	}
}

func matchesLimit(limit *openaiapi.SpendLimit, expected spendLimitModel) bool {
	if limit == nil {
		return false
	}
	return limit.ThresholdAmount == expected.AmountCents.ValueInt64() &&
		limit.Currency == expected.Currency.ValueString() &&
		limit.Interval == expected.Interval.ValueString()
}

func supportedLimit(limit *openaiapi.SpendLimit) bool {
	return limit != nil && limit.ThresholdAmount >= 1 && limit.Currency == "USD" && limit.Interval == "month"
}

func remoteLimitStateValue(limit *openaiapi.SpendLimit) spendLimitModel {
	amount := int64(0)
	if supportedLimit(limit) {
		amount = limit.ThresholdAmount
	}
	return spendLimitModel{AmountCents: types.Int64Value(amount), Currency: types.StringValue("USD"), Interval: types.StringValue("month")}
}

func clearMatchingRecovery(journalPath, keyID string) error {
	record, err := readRecovery(journalPath)
	if err != nil {
		return err
	}
	if record == nil || record.KeyID != keyID {
		return nil
	}
	return clearRecovery(journalPath, record.OperationID)
}

func isHTTPStatus(err error, status int) bool {
	var apiErr interface{ StatusCode() int }
	return errors.As(err, &apiErr) && apiErr.StatusCode() == status
}

var _ resource.Resource = (*serviceAccountAPIKeyResource)(nil)
var _ resource.ResourceWithConfigure = (*serviceAccountAPIKeyResource)(nil)

type positiveLimitValidator struct{}
type fixedValueValidator struct {
	Expected string
	Name     string
}
type repositoryValidator struct{}
type secretNameValidator struct{}

func (positiveLimitValidator) Description(context.Context) string {
	return "Must be at least one cent."
}

func (positiveLimitValidator) MarkdownDescription(ctx context.Context) string {
	return positiveLimitValidator{}.Description(ctx)
}

func (positiveLimitValidator) ValidateInt64(_ context.Context, req validator.Int64Request, resp *validator.Int64Response) {
	if !req.ConfigValue.IsNull() && !req.ConfigValue.IsUnknown() && req.ConfigValue.ValueInt64() < 1 {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid spend_limit", "The monthly USD spend limit must be at least one cent.")
	}
}

func (v fixedValueValidator) Description(context.Context) string {
	return fmt.Sprintf("Must be %q.", v.Expected)
}

func (v fixedValueValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v fixedValueValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if req.ConfigValue.ValueString() != v.Expected {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid spend_limit", fmt.Sprintf("The spend_limit.%s value must be %q.", v.Name, v.Expected))
	}
}

func (repositoryValidator) Description(context.Context) string {
	return "Must be in owner/repo format."
}

func (repositoryValidator) MarkdownDescription(ctx context.Context) string {
	return repositoryValidator{}.Description(ctx)
}

var repositoryPattern = regexp.MustCompile(`^[^/\s]+/[^/\s]+$`)

func (repositoryValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if !repositoryPattern.MatchString(req.ConfigValue.ValueString()) {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid delivery_target.repository", "Set delivery_target.repository as owner/repo.")
	}
}

var secretNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func (secretNameValidator) Description(context.Context) string {
	return "Use only letters, digits, or underscores; start with a letter or underscore and do not use the GITHUB_ prefix."
}

func (v secretNameValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v secretNameValidator) ValidateString(ctx context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	name := req.ConfigValue.ValueString()
	if !secretNamePattern.MatchString(name) || strings.HasPrefix(strings.ToUpper(name), "GITHUB_") {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid delivery_target.secret_name", v.Description(ctx))
	}
}
