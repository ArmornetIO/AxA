package chain

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func add(id string) Stage[string] {
	return Func[string]{ID: id, Fn: func(_ context.Context, in string) (string, error) { return in + id, nil }}
}

func TestSerial(t *testing.T) {
	got, err := Serial(add("a"), add("b")).Run(context.Background(), ">")
	if err != nil || got != ">ab" {
		t.Fatalf("got %q, %v", got, err)
	}

	boom := errors.New("boom")
	bad := Func[string]{ID: "bad", Fn: func(context.Context, string) (string, error) { return "", boom }}
	got, err = Serial(add("a"), bad, add("c")).Run(context.Background(), ">")
	if !errors.Is(err, boom) || !strings.HasPrefix(err.Error(), "bad: ") || got != ">a" {
		t.Fatalf("a failed stage must stop the chain, and name itself: %q, %v", got, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Serial(add("a")).Run(ctx, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled context must stop the chain: %v", err)
	}
}
