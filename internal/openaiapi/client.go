package openaiapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	openai "github.com/openai/openai-go/v4"
	"github.com/openai/openai-go/v4/option"
	"github.com/openai/openai-go/v4/packages/respjson"
)

type Client struct {
	sdk *openai.Client
}

const maxResponseBytes = 1 << 20

type APIError struct{ statusCode int }
type statusError struct{ code int }
type responseSizeError struct{}

func (e *statusError) Error() string     { return "HTTP response error" }
func (*responseSizeError) Error() string { return "response size limit exceeded" }

func (e *APIError) Error() string {
	return fmt.Sprintf("OpenAI API returned HTTP status %d", e.statusCode)
}
func (e *APIError) StatusCode() int { return e.statusCode }

type CreatedKey struct {
	ID         string
	Value      string
	SpendLimit *SpendLimit
}

type KeyMetadata struct {
	ID         string
	OwnerID    string
	OwnerType  string
	Status     string
	SpendLimit *SpendLimit
}

type SpendLimit struct {
	ThresholdAmount int64  `json:"threshold_amount"`
	Currency        string `json:"currency"`
	Interval        string `json:"interval"`
}

func NewClient(baseURL, adminKey string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	copy := *httpClient
	copy.Timeout = 30 * time.Second
	copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if !strings.HasSuffix(baseURL, "/") {
		baseURL += "/"
	}
	sdk := openai.NewClient(
		option.WithBaseURL(baseURL),
		option.WithAdminAPIKey(adminKey),
		option.WithHTTPClient(&copy),
		option.WithMaxRetries(0),
		option.WithRequestTimeout(30*time.Second),
		option.WithUnsafeAllowHTTP(),
		option.WithMiddleware(func(req *http.Request, next option.MiddlewareNext) (*http.Response, error) {
			response, err := next(req)
			if err == nil && response.Body != nil && response.StatusCode >= 200 && response.StatusCode < 300 {
				body, readErr := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
				response.Body.Close()
				if readErr != nil {
					return nil, readErr
				}
				if len(body) > maxResponseBytes {
					return nil, &responseSizeError{}
				}
				response.Body = io.NopCloser(strings.NewReader(string(body)))
			}
			if err == nil && (response.StatusCode < 200 || response.StatusCode >= 300) {
				response.Body.Close()
				return nil, &statusError{response.StatusCode}
			}
			return response, err
		}),
	)
	return &Client{sdk: &sdk}
}

func (c *Client) CreateServiceAccountKey(ctx context.Context, projectID, serviceAccountID string, limit int64) (CreatedKey, error) {
	result, err := c.sdk.Admin.Organization.Projects.ServiceAccounts.APIKeys.New(ctx, projectID, serviceAccountID,
		openai.AdminOrganizationProjectServiceAccountAPIKeyNewParams{
			SpendLimit: openai.AdminOrganizationProjectServiceAccountAPIKeyNewParamsSpendLimit{ThresholdAmount: limit},
		})
	if err != nil {
		return CreatedKey{}, sanitizeError(err)
	}
	spendLimit := decodeSpendLimit(result.RawJSON())
	return CreatedKey{ID: result.ID, Value: result.Value, SpendLimit: spendLimit}, nil
}

func (c *Client) GetProjectKey(ctx context.Context, projectID, keyID string) (KeyMetadata, error) {
	result, err := c.sdk.Admin.Organization.Projects.APIKeys.Get(ctx, projectID, keyID, option.WithQuery("include_disabled", "true"))
	if err != nil {
		return KeyMetadata{}, sanitizeError(err)
	}
	return metadata(result.ID, string(result.Status), result.Owner, result.JSON.ExtraFields, result.RawJSON()), nil
}

func (c *Client) UpdateProjectKeyLimit(ctx context.Context, projectID, keyID string, limit int64) (KeyMetadata, error) {
	result, err := c.sdk.Admin.Organization.Projects.APIKeys.Update(ctx, projectID, keyID,
		openai.AdminOrganizationProjectAPIKeyUpdateParams{
			SpendLimit: openai.AdminOrganizationProjectAPIKeyUpdateParamsSpendLimit{ThresholdAmount: limit},
		})
	if err != nil {
		return KeyMetadata{}, sanitizeError(err)
	}
	return metadata(result.ID, string(result.Status), result.Owner, result.JSON.ExtraFields, result.RawJSON()), nil
}

func (c *Client) DeleteProjectKey(ctx context.Context, projectID, keyID string) error {
	result, err := c.sdk.Admin.Organization.Projects.APIKeys.Delete(ctx, projectID, keyID)
	if err != nil {
		return sanitizeError(err)
	}
	if result == nil || result.ID != keyID || !result.Deleted {
		return fmt.Errorf("OpenAI API returned an invalid key deletion response")
	}
	return nil
}

func metadata(id, status string, owner openai.ProjectAPIKeyOwner, fields map[string]respjson.Field, raw string) KeyMetadata {
	ownerID := owner.ServiceAccount.ID
	if owner.Type == "user" {
		ownerID = owner.User.ID
	}
	var limit *SpendLimit
	if field := fields["spend_limit"]; field.Valid() {
		limit = decodeSpendLimit(field.Raw())
	} else {
		limit = decodeSpendLimit(raw)
	}
	return KeyMetadata{ID: id, OwnerID: ownerID, OwnerType: owner.Type, Status: status, SpendLimit: limit}
}

func decodeSpendLimit(raw string) *SpendLimit {
	var response struct {
		SpendLimit *SpendLimit `json:"spend_limit"`
	}
	if err := json.Unmarshal([]byte(raw), &response); err != nil {
		return nil
	}
	return response.SpendLimit
}

func sanitizeError(err error) error {
	if err == nil {
		return nil
	}
	var apiErr *openai.Error
	if errors.As(err, &apiErr) {
		return &APIError{statusCode: apiErr.StatusCode}
	}
	var responseErr *statusError
	if errors.As(err, &responseErr) {
		return &APIError{statusCode: responseErr.code}
	}
	var sizeErr *responseSizeError
	if errors.As(err, &sizeErr) {
		return fmt.Errorf("OpenAI API response exceeded the size limit")
	}
	if strings.Contains(err.Error(), "error parsing response json") {
		return fmt.Errorf("OpenAI API returned invalid JSON")
	}
	return fmt.Errorf("OpenAI API request failed")
}
