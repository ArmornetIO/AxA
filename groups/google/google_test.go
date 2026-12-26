package google

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestGroups(t *testing.T) {
	// svc is in readers (over two pages) and eng; readers is inside all, and
	// all is inside readers, a loop the walk must survive.
	parents := map[string][]string{
		"svc@acme.example":     {"readers@acme.example", "eng@acme.example"},
		"readers@acme.example": {"all@acme.example"},
		"all@acme.example":     {"readers@acme.example"},
	}
	var asked []string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key, tok := r.URL.Query().Get("userKey"), r.URL.Query().Get("pageToken")
		asked = append(asked, key+" "+tok)
		if status != http.StatusOK {
			http.Error(w, `{"error":"forbidden for svc@acme.example"}`, status)
			return
		}
		var groups []map[string]string
		for _, g := range parents[key] {
			groups = append(groups, map[string]string{"email": g})
		}
		page := map[string]any{"groups": groups}
		if key == "svc@acme.example" && tok == "" {
			page = map[string]any{"groups": groups[:1], "nextPageToken": "p2"}
		} else if key == "svc@acme.example" {
			page = map[string]any{"groups": groups[1:]}
		}
		_ = json.NewEncoder(w).Encode(page)
	}))
	defer srv.Close()
	src := &Source{Client: srv.Client(), BaseURL: srv.URL}
	ctx := context.Background()

	got, err := src.Groups(ctx, "svc@acme.example")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"readers@acme.example", "eng@acme.example", "all@acme.example"}; !slices.Equal(got, want) {
		t.Errorf("groups = %v, want %v", got, want)
	}
	if want := []string{"svc@acme.example ", "svc@acme.example p2", "readers@acme.example ", "eng@acme.example ", "all@acme.example "}; !slices.Equal(asked, want) {
		t.Errorf("asked %q, want %q", asked, want)
	}

	// A second exchange inside the TTL costs no directory call.
	asked = nil
	if _, err := src.Groups(ctx, "svc@acme.example"); err != nil || len(asked) != 0 {
		t.Errorf("cached lookup asked %q, err %v", asked, err)
	}

	// Refused or unknown must be an error: "no groups" would sign the agent in
	// with less access and no trace of why. Once the answer is stale, a
	// refusal is not hidden by it.
	src.cache["svc@acme.example"] = entry{until: time.Now().Add(-time.Second)}
	status = http.StatusForbidden
	if _, err := src.Groups(ctx, "svc@acme.example"); err == nil {
		t.Error("a 403 from the directory read as no groups")
	}
	if _, err := src.Groups(ctx, ""); err == nil {
		t.Error("an empty email read as no groups")
	}
}

func TestTransitive(t *testing.T) {
	// A diamond (svc → a, b → top) and a loop (top → svc) each walk once.
	graph := map[string][]string{"svc": {"a", "b"}, "a": {"top"}, "b": {"top"}, "top": {"svc"}}
	var asked []string
	got, err := transitive("svc", func(k string) ([]string, error) {
		asked = append(asked, k)
		return graph[k], nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a", "b", "top"}; !slices.Equal(got, want) {
		t.Errorf("groups = %v, want %v", got, want)
	}
	if want := []string{"svc", "a", "b", "top"}; !slices.Equal(asked, want) {
		t.Errorf("asked %v, want %v", asked, want)
	}

	// A failure partway is the walk's failure, never a shorter list.
	_, err = transitive("svc", func(k string) ([]string, error) {
		if k == "b" {
			return nil, errors.New("directory down")
		}
		return graph[k], nil
	})
	if err == nil {
		t.Error("a failed parent lookup returned a partial list")
	}
}

func TestDirectPageBudget(t *testing.T) {
	// A directory that never stops paging is cut off at the budget.
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_ = json.NewEncoder(w).Encode(map[string]any{"groups": []map[string]string{{"email": "g@acme.example"}}, "nextPageToken": "more"})
	}))
	defer srv.Close()
	src := &Source{Client: srv.Client()}
	left := 3
	if _, err := src.direct(context.Background(), srv.URL, "svc@acme.example", &left); err == nil {
		t.Error("endless pages returned a list")
	}
	if calls != 3 || left != 0 {
		t.Errorf("calls = %d, left = %d; want 3 and 0", calls, left)
	}
}
