package ticket

import "errors"

// EnvCredentials are server-wide credentials read from the environment
// (NOCTOWER_JIRA_* and NOCTOWER_SERVICENOW_*). An integration may use them
// only when a super admin turned that on, and they are only ever sent to the
// base URL configured next to them.
type EnvCredentials struct {
	JiraURL, JiraUser, JiraToken                                       string
	ServiceNowURL, ServiceNowUser, ServiceNowPassword, ServiceNowToken string
}

// Available reports whether server credentials exist for kind.
func (e EnvCredentials) Available(kind string) bool {
	switch kind {
	case KindJira:
		return e.JiraURL != "" && e.JiraToken != ""
	case KindServiceNow:
		return e.ServiceNowURL != "" && (e.ServiceNowPassword != "" || e.ServiceNowToken != "")
	}
	return false
}

// ErrEnvEndpoint is returned when an integration's base URL differs from the
// URL the server credentials belong to.
var ErrEnvEndpoint = errors.New("server credentials can only be used with the base URL configured next to them")

// For returns the settings (with the environment's user name) and
// credentials to use for an integration that relies on server credentials.
func (e EnvCredentials) For(kind string, s Settings) (Settings, Credentials, error) {
	if !e.Available(kind) {
		return s, Credentials{}, permanentf("no server credentials are configured for %s", kind)
	}
	switch kind {
	case KindJira:
		if !SameEndpoint(s.BaseURL, e.JiraURL) {
			return s, Credentials{}, permanent{ErrEnvEndpoint.Error()}
		}
		s.Username = e.JiraUser
		if s.Auth == AuthJiraCloud && e.JiraUser == "" {
			return s, Credentials{}, permanentf("NOCTOWER_JIRA_USER is needed for jira cloud")
		}
		return s, Credentials{Token: e.JiraToken}, nil
	default:
		if !SameEndpoint(s.BaseURL, e.ServiceNowURL) {
			return s, Credentials{}, permanent{ErrEnvEndpoint.Error()}
		}
		s.Username = e.ServiceNowUser
		if s.Auth == AuthOAuth {
			if e.ServiceNowToken == "" {
				return s, Credentials{}, permanentf("NOCTOWER_SERVICENOW_TOKEN is not set")
			}
			return s, Credentials{Token: e.ServiceNowToken}, nil
		}
		if e.ServiceNowUser == "" || e.ServiceNowPassword == "" {
			return s, Credentials{}, permanentf("NOCTOWER_SERVICENOW_USER and NOCTOWER_SERVICENOW_PASSWORD are needed for basic auth")
		}
		return s, Credentials{Password: e.ServiceNowPassword}, nil
	}
}
