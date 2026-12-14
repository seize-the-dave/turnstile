package demo

import (
	"net/url"
	"strings"
)

// Config holds playground and resource-server settings.
type Config struct {
	ListenAddr          string
	Issuer              string
	ClientID            string
	ClientSecret        string
	RedirectURI         string
	PostLogoutRedirect  string
	Resource            string
	PublicBaseURL       string
	DeviceClientID      string
	CIBAClientID        string
	CIBAClientSecret    string
}

// DefaultConfig returns defaults aligned with configs/clients.example.json.
func DefaultConfig() Config {
	return Config{
		ListenAddr:         ":9000",
		Issuer:             "http://localhost:8080",
		ClientID:           "demo-client",
		ClientSecret:       "demo-secret",
		RedirectURI:        "http://localhost:9000/callback",
		PostLogoutRedirect: "http://localhost:9000/logout",
		Resource:           "https://api.example.com",
		PublicBaseURL:      "http://localhost:9000",
		DeviceClientID:     "tv-device",
		CIBAClientID:       "ciba-client",
		CIBAClientSecret:   "ciba-secret",
	}
}

// Normalize trims and validates URLs used at startup.
func (c *Config) Normalize() error {
	c.Issuer = strings.TrimRight(strings.TrimSpace(c.Issuer), "/")
	c.Resource = strings.TrimSpace(c.Resource)
	c.PublicBaseURL = strings.TrimRight(strings.TrimSpace(c.PublicBaseURL), "/")
	if _, err := url.Parse(c.Issuer); err != nil {
		return err
	}
	if _, err := url.Parse(c.Resource); err != nil {
		return err
	}
	if _, err := url.Parse(c.PublicBaseURL); err != nil {
		return err
	}
	return nil
}