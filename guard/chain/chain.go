// Package chain runs stages in series, each on the previous one's output.
//
// Any link may veto: a stage's error stops the chain and the caller must not
// use the value (fail closed). That is the one error policy, decided here so no
// caller has to: "a check broke" and "let it through" must never be the same
// thing.
package chain

import (
	"context"
	"fmt"
)

// Stage changes a value, or refuses it with an error.
type Stage[T any] interface {
	Name() string
	Run(ctx context.Context, in T) (T, error)
}

// Func adapts a function into a Stage.
type Func[T any] struct {
	ID string
	Fn func(ctx context.Context, in T) (T, error)
}

func (f Func[T]) Name() string                             { return f.ID }
func (f Func[T]) Run(ctx context.Context, in T) (T, error) { return f.Fn(ctx, in) }

type serial[T any] []Stage[T]

// Serial runs stages in order. A chain is a Stage, so it nests.
func Serial[T any](stages ...Stage[T]) Stage[T] { return serial[T](stages) }

func (s serial[T]) Name() string { return "serial" }

func (s serial[T]) Run(ctx context.Context, in T) (T, error) {
	for _, st := range s {
		if err := ctx.Err(); err != nil {
			return in, err
		}
		out, err := st.Run(ctx, in)
		if err != nil {
			return in, fmt.Errorf("%s: %w", st.Name(), err)
		}
		in = out
	}
	return in, nil
}
