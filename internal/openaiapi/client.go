package openaiapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	openai "github.com/openai/openai-go/v4"
	"github.com/openai/openai-go/v4/option"
	"github.com/openai/openai-go/v4/packages/respjson"
	"golang.org/x/crypto/nacl/box"
)

type Client struct {
	sdk           *openai.Client
	httpClient    *http.Client
	githubBaseURL string
	githubToken   string
}

const maxResponseBytes = 1 << 20

type APIError struct{ statusCode int }
type statusError struct{ code int }
type responseSizeError struct{}
type gitHubAPIError struct{ statusCode int }

type DeliveryError struct {
	confirmed bool
	message   string
}

func (e *statusError) Error() string     { return "HTTP response error" }
func (*responseSizeError) Error() string { return "response size limit exceeded" }
func (e *gitHubAPIError) Error() string {
	return fmt.Sprintf("GitHub API returned HTTP status %d", e.statusCode)
}
func (e *gitHubAPIError) StatusCode() int { return e.statusCode }

func (e *DeliveryError) Error() string {
	return e.message
}

func (e *DeliveryError) Confirmed() bool {
	return e != nil && e.confirmed
}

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

type GitHubPublicKey struct {
	KeyID string `json:"key_id"`
	Key   string `json:"key"`
}

type GitHubDeliveryTarget struct {
	Repository string
	SecretName string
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
	return &Client{sdk: &sdk, httpClient: &copy}
}

func (c *Client) ConfigureGitHub(baseURL, token string) {
	c.githubBaseURL = strings.TrimRight(baseURL, "/")
	c.githubToken = token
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

func (c *Client) GetGitHubRepoPublicKey(ctx context.Context, repository string) (GitHubPublicKey, error) {
	owner, repo, err := splitRepository(repository)
	if err != nil {
		return GitHubPublicKey{}, fmt.Errorf("invalid delivery repository")
	}
	endpoint, err := c.gitHubURL("/repos/%s/%s/actions/secrets/public-key", owner, repo)
	if err != nil {
		return GitHubPublicKey{}, err
	}
	req, err := c.newGitHubRequest(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return GitHubPublicKey{}, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return GitHubPublicKey{}, fmt.Errorf("GitHub API request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return GitHubPublicKey{}, &gitHubAPIError{statusCode: resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return GitHubPublicKey{}, fmt.Errorf("GitHub API request failed")
	}
	if len(body) > maxResponseBytes {
		return GitHubPublicKey{}, fmt.Errorf("GitHub API response exceeded the size limit")
	}
	var key GitHubPublicKey
	if err := json.Unmarshal(body, &key); err != nil || key.KeyID == "" || key.Key == "" {
		return GitHubPublicKey{}, fmt.Errorf("GitHub API returned invalid JSON")
	}
	return key, nil
}

func (c *Client) DeliverGitHubActionsSecret(ctx context.Context, target GitHubDeliveryTarget, publicKey GitHubPublicKey, secretValue string) error {
	owner, repo, err := splitRepository(target.Repository)
	if err != nil {
		return &DeliveryError{confirmed: true, message: "invalid delivery repository"}
	}
	if strings.TrimSpace(target.SecretName) == "" {
		return &DeliveryError{confirmed: true, message: "invalid delivery secret name"}
	}
	decoded, err := base64.StdEncoding.DecodeString(publicKey.Key)
	if err != nil || len(decoded) != 32 {
		return &DeliveryError{confirmed: true, message: "invalid GitHub public key"}
	}
	var recipient [32]byte
	copy(recipient[:], decoded)
	encryptedValue, err := box.SealAnonymous(nil, []byte(secretValue), &recipient, rand.Reader)
	if err != nil {
		return &DeliveryError{confirmed: true, message: "unable to encrypt key for GitHub delivery"}
	}
	payload, err := json.Marshal(map[string]string{
		"encrypted_value": base64.StdEncoding.EncodeToString(encryptedValue),
		"key_id":          publicKey.KeyID,
	})
	if err != nil {
		return &DeliveryError{confirmed: true, message: "unable to prepare GitHub delivery request"}
	}
	endpoint, err := c.gitHubURL("/repos/%s/%s/actions/secrets/%s", owner, repo, url.PathEscape(target.SecretName))
	if err != nil {
		return &DeliveryError{confirmed: true, message: "invalid GitHub API base URL"}
	}
	req, err := c.newGitHubRequest(ctx, http.MethodPut, endpoint, bytes.NewReader(payload))
	if err != nil {
		return &DeliveryError{confirmed: true, message: "invalid GitHub delivery configuration"}
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return &DeliveryError{confirmed: false, message: "GitHub secret delivery outcome is unresolved"}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &DeliveryError{confirmed: true, message: "GitHub secret delivery failed"}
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

func splitRepository(repository string) (string, string, error) {
	parts := strings.Split(repository, "/")
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return "", "", fmt.Errorf("invalid repository")
	}
	return url.PathEscape(parts[0]), url.PathEscape(parts[1]), nil
}

func (c *Client) gitHubURL(format string, args ...any) (string, error) {
	if strings.TrimSpace(c.githubToken) == "" {
		return "", fmt.Errorf("missing GitHub token")
	}
	base, err := url.Parse(c.githubBaseURL)
	if err != nil {
		return "", fmt.Errorf("invalid GitHub API base URL")
	}
	base.Path = strings.TrimRight(base.Path, "/") + fmt.Sprintf(format, args...)
	base.RawQuery = ""
	base.Fragment = ""
	return base.String(), nil
}

func (c *Client) newGitHubRequest(ctx context.Context, method, endpoint string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, fmt.Errorf("invalid request")
	}
	req.Header.Set("Authorization", "Bearer "+c.githubToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}
