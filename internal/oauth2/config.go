package oauth2

import "time"

// ServerConfig holds authorization server timing and defaults.
type ServerConfig struct {
	AuthorizationCodeTTL time.Duration
	AccessTokenTTL       time.Duration
	RefreshTokenTTL      time.Duration
	DeviceCodeTTL        time.Duration
	DevicePollInterval   time.Duration
	CIBAAuthReqTTL       time.Duration
	CIBAPollInterval     time.Duration
	FAPICIBA             bool
	PARTTL               time.Duration
	IDTokenTTL           time.Duration
}

// DefaultConfig returns RFC-aligned default lifetimes.
func DefaultConfig() ServerConfig {
	return ServerConfig{
		AuthorizationCodeTTL: 10 * time.Minute,
		AccessTokenTTL:       time.Hour,
		RefreshTokenTTL:      24 * time.Hour * 30,
		DeviceCodeTTL:        30 * time.Minute,
		DevicePollInterval:   5 * time.Second,
		CIBAAuthReqTTL:       10 * time.Minute,
		CIBAPollInterval:     5 * time.Second,
		PARTTL:               90 * time.Second,
		IDTokenTTL:           time.Hour,
	}
}
