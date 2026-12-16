package oauth2

import "strings"

// Authentication Method Reference (AMR) values from the IANA registry
// established by RFC 8176 section 2 (https://www.rfc-editor.org/rfc/rfc8176#section-2).
// Custom values may still be emitted by authenticators; these constants cover
// the initial RFC 8176 registry set.
const (
	// AMRFace indicates facial recognition (RFC 8176 section 2).
	AMRFace = "face"
	// AMRFingerprint indicates fingerprint biometric (RFC 8176 section 2).
	AMRFingerprint = "fpt"
	// AMRGeo indicates use of geolocation information (RFC 8176 section 2).
	AMRGeo = "geo"
	// AMRHardwareKey indicates proof-of-possession of a hardware-secured key (RFC 8176 section 2).
	AMRHardwareKey = "hwk"
	// AMRIris indicates iris scan biometric (RFC 8176 section 2).
	AMRIris = "iris"
	// AMRKBA indicates knowledge-based authentication (RFC 8176 section 2).
	AMRKBA = "kba"
	// AMRMultiChannel indicates multiple-channel authentication (RFC 8176 section 2).
	AMRMultiChannel = "mca"
	// AMRMFA indicates multiple-factor authentication (RFC 8176 section 2).
	AMRMFA = "mfa"
	// AMROTP indicates one-time password (RFC 8176 section 2).
	AMROTP = "otp"
	// AMRPIN indicates personal identification number or pattern (RFC 8176 section 2).
	AMRPIN = "pin"
	// AMRPassword indicates password-based authentication (RFC 8176 section 2).
	AMRPassword = "pwd"
	// AMRRiskBased indicates risk-based authentication (RFC 8176 section 2).
	AMRRiskBased = "rba"
	// AMRRetina indicates retina scan biometric (RFC 8176 section 2).
	AMRRetina = "retina"
	// AMRSmartCard indicates smart card authentication (RFC 8176 section 2).
	AMRSmartCard = "sc"
	// AMRSMS indicates confirmation using SMS message (RFC 8176 section 2).
	AMRSMS = "sms"
	// AMRSoftwareKey indicates proof-of-possession of a software-secured key (RFC 8176 section 2).
	AMRSoftwareKey = "swk"
	// AMRTelephone indicates confirmation by telephone call (RFC 8176 section 2).
	AMRTelephone = "tel"
	// AMRUserPresence indicates user presence test (RFC 8176 section 2).
	AMRUserPresence = "user"
	// AMRVoiceBiometric indicates voice biometric (RFC 8176 section 2).
	AMRVoiceBiometric = "vbm"
	// AMRWindowsIntegrated indicates Windows Integrated Authentication (RFC 8176 section 2).
	AMRWindowsIntegrated = "wia"
)

// SupportedAMRValues returns the RFC 8176 section 2 initial registry AMR values
// understood by this authorization server
// (https://www.rfc-editor.org/rfc/rfc8176#section-2).
func SupportedAMRValues() []string {
	return []string{
		AMRFace, AMRFingerprint, AMRGeo, AMRHardwareKey, AMRIris, AMRKBA,
		AMRMultiChannel, AMRMFA, AMROTP, AMRPIN, AMRPassword, AMRRiskBased,
		AMRRetina, AMRSmartCard, AMRSMS, AMRSoftwareKey, AMRTelephone,
		AMRUserPresence, AMRVoiceBiometric, AMRWindowsIntegrated,
	}
}

// CloneAMR returns a defensive copy of amr so stored tokens and codes cannot be
// mutated through shared slice backing arrays.
func CloneAMR(amr []string) []string {
	if len(amr) == 0 {
		return nil
	}
	return append([]string(nil), amr...)
}

// NormalizeAMR trims whitespace, drops empty entries, and de-duplicates amr
// values while preserving their original order before embedding the "amr" claim
// in an ID Token (RFC 8176 section 2; OpenID Connect Core 1.0 section 2,
// https://openid.net/specs/openid-connect-core-1_0.html#IDToken).
func NormalizeAMR(amr []string) []string {
	if len(amr) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(amr))
	out := make([]string, 0, len(amr))
	for _, v := range amr {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// AMRSatisfies reports whether actual contains every required RFC 8176 AMR
// value (order-independent, https://www.rfc-editor.org/rfc/rfc8176).
// Empty required always succeeds; empty actual fails when required is non-empty.
func AMRSatisfies(actual, required []string) bool {
	req := NormalizeAMR(required)
	if len(req) == 0 {
		return true
	}
	have := make(map[string]struct{}, len(actual))
	for _, v := range NormalizeAMR(actual) {
		have[v] = struct{}{}
	}
	for _, v := range req {
		if _, ok := have[v]; !ok {
			return false
		}
	}
	return true
}

// IsKnownAMR reports whether value appears in the RFC 8176 section 2 initial
// AMR registry (https://www.rfc-editor.org/rfc/rfc8176#section-2).
func IsKnownAMR(value string) bool {
	value = strings.TrimSpace(value)
	for _, v := range SupportedAMRValues() {
		if v == value {
			return true
		}
	}
	return false
}
