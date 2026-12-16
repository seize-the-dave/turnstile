package http

import (
	"encoding/json"
	"net/http"

	"go-auth/internal/jwt"
	"go-auth/internal/oauth2"
)

type tokenErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
	ErrorURI         string `json:"error_uri,omitempty"`
}

type tokenSuccessResponse struct {
	AccessToken     string `json:"access_token"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
	RefreshToken    string `json:"refresh_token,omitempty"`
	Scope           string `json:"scope,omitempty"`
	IssuedTokenType string `json:"issued_token_type,omitempty"`
	IDToken         string `json:"id_token,omitempty"`
}

func tokenResponseJSON(tr *oauth2.TokenResponse) tokenSuccessResponse {
	return tokenSuccessResponse{
		AccessToken:     tr.AccessToken,
		TokenType:       tr.TokenType,
		ExpiresIn:       tr.ExpiresIn,
		RefreshToken:    tr.RefreshToken,
		Scope:           tr.Scope,
		IssuedTokenType: tr.IssuedTokenType,
		IDToken:         tr.IDToken,
	}
}

// writeTokenError writes an RFC 6749 section 5.2
// (https://www.rfc-editor.org/rfc/rfc6749#section-5.2) JSON error response.
//
// RFC 6749 section 5.1 (https://www.rfc-editor.org/rfc/rfc6749#section-5.1)
// requires Cache-Control: no-store and Pragma: no-cache on sensitive responses;
// section 5.2 requires HTTP 401 and a matching WWW-Authenticate header when
// client authentication via the Authorization header fails:
//
//	"If the client attempted to authenticate via the "Authorization"
//	request header field, the authorization server MUST respond with an
//	HTTP 401 (Unauthorized) status code and include the "WWW-Authenticate"
//	response header field matching the authentication scheme used by the
//	client."
func writeTokenError(w http.ResponseWriter, err error, wwwAuth bool) {
	oe := oauth2.AsOAuthError(err)
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if wwwAuth && oe.Code == oauth2.ErrInvalidClient {
		w.Header().Set("WWW-Authenticate", `Basic realm="oauth"`)
	}
	w.WriteHeader(oe.HTTPStatus())
	_ = json.NewEncoder(w).Encode(tokenErrorResponse{
		Error:            string(oe.Code),
		ErrorDescription: oe.Description,
		ErrorURI:         oe.URI,
	})
}

func writeJSON(w http.ResponseWriter, v any) error {
	return json.NewEncoder(w).Encode(v)
}

type introspectionResponse struct {
	Active               bool                         `json:"active"`
	Scope                string                       `json:"scope,omitempty"`
	ClientID             string                       `json:"client_id,omitempty"`
	Username             string                       `json:"username,omitempty"`
	Sub                  string                       `json:"sub,omitempty"`
	Aud                  []string                     `json:"aud,omitempty"`
	TokenType            string                       `json:"token_type,omitempty"`
	Exp                  int64                        `json:"exp,omitempty"`
	Iat                  int64                        `json:"iat,omitempty"`
	AuthTime             int64                        `json:"auth_time,omitempty"`
	ACR                  string                       `json:"acr,omitempty"`
	CNF                  *jwt.Confirmation            `json:"cnf,omitempty"`
	AuthorizationDetails []oauth2.AuthorizationDetail `json:"authorization_details,omitempty"`
	Act                  map[string]any               `json:"act,omitempty"`
}

func introspectionResponseJSON(r oauth2.IntrospectionResult) introspectionResponse {
	return introspectionResponse{
		Active:               r.Active,
		Scope:                r.Scope,
		ClientID:             r.ClientID,
		Username:             r.Username,
		Sub:                  r.Sub,
		Aud:                  r.Aud,
		TokenType:            r.TokenType,
		Exp:                  r.Exp,
		Iat:                  r.Iat,
		AuthTime:             r.AuthTime,
		ACR:                  r.ACR,
		CNF:                  r.Confirmation,
		AuthorizationDetails: r.AuthorizationDetails,
		Act:                  r.Act,
	}
}
