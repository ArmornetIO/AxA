package web

import "net/http"

// StepUpRequest asks to prove an upstream account for the caller's session.
type StepUpRequest struct {
	ConnectorID string `json:"connector_id" binding:"required"`
	Intent      string `json:"intent" binding:"required"`
}

// StepUpStarted carries the issuer URL the browser goes to next.
type StepUpStarted struct {
	AuthorizeURL string `json:"authorize_url"`
}

// StepUpStarter is Handlers.StartStepUp: on failure it has already answered.
type StepUpStarter func(w http.ResponseWriter, r *http.Request, orgID, connectorID, intent string) (string, bool)

func (a *Admin) stepUpRoutes() []adminRow {
	ready := func() bool { return a.StepUp != nil }
	return []adminRow{
		{http.MethodPost, "/api/auth/step-up", "handleStepUpAuthorize", ready, a.orgAdmin(a.startStepUp), StepUpRequest{}, []Response{{Status: http.StatusOK, Body: StepUpStarted{}}}},
	}
}

// startStepUp binds the round trip to the org the caller acts in, never one
// the body names: the proof it returns is acted on for that org.
func (a *Admin) startStepUp(w http.ResponseWriter, r *http.Request) {
	var in StepUpRequest
	if err := readJSON(r, &in); err != nil || in.ConnectorID == "" || in.Intent == "" {
		refuse(w, http.StatusBadRequest, "unknown intent")
		return
	}
	if u, ok := a.StepUp(w, r, callerFrom(r).OrgID, in.ConnectorID, in.Intent); ok {
		writeJSON(w, http.StatusOK, StepUpStarted{AuthorizeURL: u})
	}
}
