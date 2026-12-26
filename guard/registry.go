package guard

import (
	"context"
	"slices"
)

// all is every guard, in the order they run within each direction: what
// shrinks or refuses the request before what adds to it, and the cheap
// output checks before the full screen.
var all = []string{"budget", "secrets", "invisible", "jailbreak", "injection", "spotlight", "hardening", "canary", "json", "screen"}

// Names is every guard, in run order.
func Names() []string { return slices.Clone(all) }

// A guard is an input, an output, or both.
var inputs = map[string]func(context.Context, *Call, Request) (Request, error){
	"budget":    budget,
	"secrets":   secrets,
	"invisible": invisible,
	"jailbreak": jailbreak,
	"injection": injection,
	"spotlight": spotlight,
	"hardening": hardening,
}

var outputs = map[string]func(context.Context, *Call, Answer) (Answer, error){
	"canary": canary,
	"json":   jsonShape,
	"screen": screenAnswer,
}
