package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandleError_SaysOnlyWhatTheTableSays(t *testing.T) {
	for name, c := range map[string]struct {
		err    error
		status int
		code   string
	}{
		"a refusal":             {ErrInviteRevoked, http.StatusForbidden, "invite_revoked"},
		"a refusal with reason": {fmt.Errorf("%w: pq: secret detail", ErrNotMember), http.StatusForbidden, "not_member"},
		"anything else":         {errors.New("pq: secret detail"), http.StatusInternalServerError, "internal"},
	} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handleError(rec, httptest.NewRequest(http.MethodGet, "/", nil), c.err)
			if rec.Code != c.status || !strings.Contains(rec.Body.String(), `"code":"`+c.code+`"`) || strings.Contains(rec.Body.String(), "secret") {
				t.Fatalf("%d %s; want %d with code %s and no cause", rec.Code, rec.Body, c.status, c.code)
			}
		})
	}
}

func TestEveryErrorHasText(t *testing.T) {
	for e := range numErrors {
		if errorText[e].status == 0 || errorText[e].code == "" || errorText[e].message == "" {
			t.Errorf("Error %d has no row in errorText", e)
		}
	}
}
