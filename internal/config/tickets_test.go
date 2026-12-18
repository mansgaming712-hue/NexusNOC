package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTicketEnv(t *testing.T) {
	for _, env := range []map[string]string{
		{"NEXUSNOC_JIRA_URL": "http://jira.example.com"},
		{"NEXUSNOC_JIRA_URL": "https://user:pw@jira.example.com"},
		{"NEXUSNOC_JIRA_URL": "https://jira.example.com?x=1"},
		{"NEXUSNOC_JIRA_TOKEN": "tok"},
		{"NEXUSNOC_SERVICENOW_PASSWORD": "pw"},
		{"NEXUSNOC_SERVICENOW_URL": "ftp://sn.example.com"},
		{"NEXUSNOC_TICKETS_ALLOW_HTTP": "maybe"},
		// A user name alone is never used: it must come with its secret.
		{"NEXUSNOC_JIRA_URL": "https://acme.atlassian.net", "NEXUSNOC_JIRA_USER": "noc@example.com"},
		{"NEXUSNOC_JIRA_USER": "noc@example.com"},
		{"NEXUSNOC_SERVICENOW_URL": "https://sn.example.com", "NEXUSNOC_SERVICENOW_USER": "svc"},
		{"NEXUSNOC_SERVICENOW_USER": "svc"},
		// Basic auth needs the user too.
		{"NEXUSNOC_SERVICENOW_URL": "https://sn.example.com", "NEXUSNOC_SERVICENOW_PASSWORD": "pw"},
	} {
		for k, v := range env {
			t.Setenv(k, v)
		}
		if _, err := Load(); err == nil {
			t.Errorf("%v accepted", env)
		}
		for k := range env {
			t.Setenv(k, "")
		}
	}
	f := filepath.Join(t.TempDir(), "tok")
	if err := os.WriteFile(f, []byte("file-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEXUSNOC_JIRA_URL", "https://acme.atlassian.net/")
	t.Setenv("NEXUSNOC_JIRA_USER", "noc@example.com")
	t.Setenv("NEXUSNOC_JIRA_TOKEN_FILE", f)
	t.Setenv("NEXUSNOC_SERVICENOW_URL", "http://sn.lab.example")
	t.Setenv("NEXUSNOC_SERVICENOW_USER", "svc")
	t.Setenv("NEXUSNOC_SERVICENOW_PASSWORD", "pw")
	t.Setenv("NEXUSNOC_TICKETS_ALLOW_HTTP", "true")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	tk := c.Tickets
	if tk.JiraURL != "https://acme.atlassian.net" || tk.JiraToken != "file-token" || tk.JiraUser != "noc@example.com" || !tk.AllowHTTP ||
		tk.ServiceNowURL != "http://sn.lab.example" || tk.ServiceNowPassword != "pw" {
		t.Fatalf("%+v", tk)
	}
}
