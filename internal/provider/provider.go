package provider

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/PrisaMedia-Public/terraform-provider-openai-access/internal/openaiapi"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	providerschema "github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type OpenAIProvider struct {
	version string
}

type providerModel struct {
	AdminAPIKey   types.String `tfsdk:"admin_api_key"`
	GitHubToken   types.String `tfsdk:"github_token"`
	RecoveryDir   types.String `tfsdk:"recovery_dir"`
	BaseURL       types.String `tfsdk:"base_url"`
	GitHubBaseURL types.String `tfsdk:"github_base_url"`
}

type providerData struct {
	client      *openaiapi.Client
	recoveryDir string
}

func New(version string) provider.Provider {
	return &OpenAIProvider{version: version}
}

func (p *OpenAIProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "openaiaccess"
	resp.Version = p.version
}

func (p *OpenAIProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = providerschema.Schema{
		Attributes: map[string]providerschema.Attribute{
			"admin_api_key": providerschema.StringAttribute{
				Optional:  true,
				Sensitive: true,
				Description: "OpenAI organization admin API key. Defaults to the OPENAI_ADMIN_KEY " +
					"environment variable.",
			},
			"recovery_dir": providerschema.StringAttribute{
				Required:    true,
				Description: "Persistent local directory for non-secret issuance recovery records.",
			},
			"github_token": providerschema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "GitHub token with repository secrets write access. Defaults to the GITHUB_TOKEN environment variable.",
			},
			"base_url": providerschema.StringAttribute{
				Optional:    true,
				Description: "OpenAI API base URL. Defaults to https://api.openai.com/v1; override for local testing.",
			},
			"github_base_url": providerschema.StringAttribute{
				Optional:    true,
				Description: "GitHub API base URL. Defaults to https://api.github.com; override for local testing.",
			},
		},
	}
}

func (p *OpenAIProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var config providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	adminKey := config.AdminAPIKey.ValueString()
	if config.AdminAPIKey.IsNull() || adminKey == "" {
		adminKey = os.Getenv("OPENAI_ADMIN_KEY")
	}
	if strings.TrimSpace(adminKey) == "" {
		resp.Diagnostics.AddError("Missing OpenAI admin API key", "Set admin_api_key or OPENAI_ADMIN_KEY.")
		return
	}
	githubToken := config.GitHubToken.ValueString()
	if config.GitHubToken.IsNull() || githubToken == "" {
		githubToken = os.Getenv("GITHUB_TOKEN")
	}
	if strings.TrimSpace(githubToken) == "" {
		resp.Diagnostics.AddError("Missing GitHub token", "Set github_token or GITHUB_TOKEN.")
		return
	}

	recoveryDir := config.RecoveryDir.ValueString()
	if recoveryDir == "" || !filepath.IsAbs(recoveryDir) {
		resp.Diagnostics.AddError("Invalid recovery directory", "recovery_dir must be an absolute, persistent local directory.")
		return
	}
	recoveryDir = filepath.Clean(recoveryDir)
	if err := os.MkdirAll(recoveryDir, 0o700); err != nil {
		resp.Diagnostics.AddError("Unable to prepare recovery directory", "Could not create recovery_dir.")
		return
	}

	baseURL := config.BaseURL.ValueString()
	if config.BaseURL.IsNull() || baseURL == "" {
		baseURL = "https://api.openai.com/v1"
	}
	parsed, err := url.Parse(baseURL)
	isOpenAIHTTPS := err == nil && parsed.Scheme == "https" && strings.EqualFold(parsed.Hostname(), "api.openai.com")
	if err != nil || parsed.Host == "" || (!isOpenAIHTTPS && !isLoopbackHTTP(parsed)) {
		resp.Diagnostics.AddError("Invalid OpenAI API base URL", "base_url must use HTTPS (HTTP is allowed only for loopback testing).")
		return
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		resp.Diagnostics.AddError("Invalid OpenAI API base URL", "base_url cannot contain user information, a query, or a fragment.")
		return
	}
	if strings.TrimRight(parsed.Path, "/") != "/v1" {
		resp.Diagnostics.AddError("Invalid OpenAI API base URL", "base_url must end in /v1.")
		return
	}
	githubBaseURL := config.GitHubBaseURL.ValueString()
	if config.GitHubBaseURL.IsNull() || githubBaseURL == "" {
		githubBaseURL = "https://api.github.com"
	}
	githubParsed, err := url.Parse(githubBaseURL)
	isGitHubHTTPS := err == nil && githubParsed.Scheme == "https" && strings.EqualFold(githubParsed.Hostname(), "api.github.com")
	if err != nil || githubParsed.Host == "" || (!isGitHubHTTPS && !isLoopbackHTTP(githubParsed)) {
		resp.Diagnostics.AddError("Invalid GitHub API base URL", "github_base_url must use HTTPS (HTTP is allowed only for loopback testing).")
		return
	}
	if githubParsed.User != nil || githubParsed.RawQuery != "" || githubParsed.Fragment != "" {
		resp.Diagnostics.AddError("Invalid GitHub API base URL", "github_base_url cannot contain user information, a query, or a fragment.")
		return
	}

	httpClient := &http.Client{Timeout: 30 * time.Second}
	client := openaiapi.NewClient(strings.TrimRight(baseURL, "/"), adminKey, httpClient)
	client.ConfigureGitHub(strings.TrimRight(githubBaseURL, "/"), githubToken)
	resp.ResourceData = providerData{
		client:      client,
		recoveryDir: recoveryDir,
	}
}

func (p *OpenAIProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{newServiceAccountAPIKeyResource}
}

func (p *OpenAIProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return nil
}

func isLoopbackHTTP(u *url.URL) bool {
	if u.Scheme != "http" {
		return false
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

var _ provider.Provider = (*OpenAIProvider)(nil)
