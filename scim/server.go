// Package scim serves SCIM 2.0 (RFC 7643, 7644) provisioning over
// directory.Service, for Okta's and Entra's provisioning clients. The protocol
// (routing, schema validation, filter and PATCH parsing, discovery) is
// github.com/elimity-com/scim; this package authenticates the IdP, binds every
// call to its org, and maps resources onto the directory, which keeps only the
// attributes it seals.
package scim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	lib "github.com/elimity-com/scim"
	scimerr "github.com/elimity-com/scim/errors"
	"github.com/elimity-com/scim/optional"
	"github.com/elimity-com/scim/schema"

	"github.com/ArmornetIO/axa/directory"
	"github.com/ArmornetIO/axa/web"
)

// maxBody bounds a request: a group PATCH of a thousand members is about
// 60 KiB.
const maxBody = 1 << 20

type Server struct {
	Directory *directory.Service
	// Base is the absolute URL the host serves Routes under, for meta.location.
	Base string

	once sync.Once
	srv  lib.Server
	err  error
}

type orgKey struct{}

// Routes are relative to Base ("/Users/{id}"); the host mounts each one with
// Base's path stripped, so a policy row keys on each. Every route
// authenticates its own bearer, discovery included: the host mounts them
// outside its session chain.
func (s *Server) Routes() []web.Route {
	type row struct {
		method, path, op string
		status           int
	}
	rows := []row{
		{http.MethodGet, "/ServiceProviderConfig", "scimServiceProviderConfig", http.StatusOK},
		{http.MethodGet, "/ResourceTypes", "scimListResourceTypes", http.StatusOK},
		{http.MethodGet, "/ResourceTypes/{id}", "scimGetResourceType", http.StatusOK},
		{http.MethodGet, "/Schemas", "scimListSchemas", http.StatusOK},
		{http.MethodGet, "/Schemas/{id}", "scimGetSchema", http.StatusOK},
		{http.MethodGet, "/Users", "scimListUsers", http.StatusOK},
		{http.MethodPost, "/Users", "scimCreateUser", http.StatusCreated},
		{http.MethodGet, "/Users/{id}", "scimGetUser", http.StatusOK},
		{http.MethodPut, "/Users/{id}", "scimReplaceUser", http.StatusOK},
		{http.MethodPatch, "/Users/{id}", "scimPatchUser", http.StatusOK},
		{http.MethodDelete, "/Users/{id}", "scimDeleteUser", http.StatusNoContent},
		{http.MethodGet, "/Groups", "scimListGroups", http.StatusOK},
		{http.MethodPost, "/Groups", "scimCreateGroup", http.StatusCreated},
		{http.MethodGet, "/Groups/{id}", "scimGetGroup", http.StatusOK},
		{http.MethodPut, "/Groups/{id}", "scimReplaceGroup", http.StatusOK},
		{http.MethodPatch, "/Groups/{id}", "scimPatchGroup", http.StatusOK},
		{http.MethodDelete, "/Groups/{id}", "scimDeleteGroup", http.StatusNoContent},
	}
	h := s.authed()
	out := make([]web.Route, 0, len(rows))
	for _, r := range rows {
		resp := []web.Response{{Status: r.status}}
		if r.status != http.StatusNoContent {
			resp[0].Body = map[string]any{}
		}
		out = append(out, web.Route{Method: r.method, Path: r.path, OperationID: r.op, Handler: h, Responses: resp})
	}
	return out
}

func (s *Server) server() (lib.Server, error) {
	s.once.Do(func() {
		// Entra sends booleans as "True"/"False". The switch is the library's
		// and process-wide; nothing else in the process uses the library.
		schema.SetAllowStringValues(true)
		s.srv, s.err = lib.NewServer(&lib.ServerArgs{
			ServiceProviderConfig: &lib.ServiceProviderConfig{
				MaxResults:       directory.MaxPage,
				SupportFiltering: true,
				SupportPatch:     true,
				AuthenticationSchemes: []lib.AuthenticationScheme{{
					Type: lib.AuthenticationTypeOauthBearerToken, Name: "Bearer token", Primary: true,
					Description: "The SCIM token an org owner mints in the directory settings.",
				}},
			},
			ResourceTypes: []lib.ResourceType{
				{
					Name: "User", Endpoint: "/Users", Description: optional.NewString("A person in the org's directory"),
					Schema:           schema.CoreUserSchema(),
					SchemaExtensions: []lib.SchemaExtension{{Schema: schema.ExtensionEnterpriseUser()}},
					Handler:          users{s},
				},
				{
					Name: "Group", Endpoint: "/Groups", Description: optional.NewString("A group in the org's directory"),
					Schema:  schema.CoreGroupSchema(),
					Handler: groups{s},
				},
			},
		}, lib.WithBaseURL(s.Base))
	})
	return s.srv, s.err
}

// authed checks the org's SCIM token and reads the body under the limit
// before the library sees the request: the library reads bodies unbounded and
// drops read errors.
func (s *Server) authed() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		tok, ok := strings.CutPrefix(h, "Bearer ")
		if !ok {
			tok, ok = strings.CutPrefix(h, "bearer ")
		}
		if !ok {
			writeError(w, r, directory.ErrUnauthorized)
			return
		}
		orgID, err := s.Directory.AuthenticateSCIM(r.Context(), strings.TrimSpace(tok))
		if err != nil {
			writeError(w, r, err)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			writeError(w, r, err)
			return
		}
		srv, err := s.server()
		if err != nil {
			writeError(w, r, err)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		srv.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), orgKey{}, orgID)))
	})
}

func org(r *http.Request) string { return r.Context().Value(orgKey{}).(string) }

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	se := scimError(r, err)
	if se.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(se.Status)
	_ = json.NewEncoder(w).Encode(se)
}

// scimError maps a directory error onto a SCIM error. Details are fixed per
// cause and never echo input; anything unmapped is logged and answered as a
// bare 500, because the library would otherwise put err.Error() in the body.
func scimError(r *http.Request, err error) scimerr.ScimError {
	var se scimerr.ScimError
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &se):
		return se
	case errors.As(err, &tooBig):
		return scimerr.ScimError{Status: http.StatusRequestEntityTooLarge, Detail: "The request body is too large."}
	case errors.Is(err, directory.ErrUnauthorized):
		return scimerr.ScimError{Status: http.StatusUnauthorized, Detail: "A valid SCIM token is required."}
	case errors.Is(err, directory.ErrNotFound):
		return scimerr.ScimError{Status: http.StatusNotFound, Detail: "No such resource."}
	case errors.Is(err, directory.ErrUniqueness):
		return scimerr.ScimErrorUniqueness
	case errors.Is(err, directory.ErrInvalidValue):
		return scimerr.ScimErrorInvalidValue
	case errors.Is(err, directory.ErrLastOwner):
		return scimerr.ScimError{Status: http.StatusConflict, ScimType: scimerr.ScimTypeMutability, Detail: "This change would remove the org's last owner."}
	}
	slog.ErrorContext(r.Context(), "scim: request failed", "method", r.Method, "path", r.URL.Path, "err", err)
	return scimerr.ScimErrorInternal
}

// handled is what a ResourceHandler returns: always a ScimError.
func handled(r *http.Request, err error) error {
	if err == nil {
		return nil
	}
	return scimError(r, err)
}
