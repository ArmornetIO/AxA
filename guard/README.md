# guard

Checks on a model call, on the way in and on the way out. Standard library only, and it knows
nothing about transports or providers: the host turns a request into text parts, and passes
the answer back through the call it was given.

```go
g, err := guard.New(guard.Config{})                   // every guard on, refusals logged

req, call, err := g.CheckRequest(ctx, guard.Facts{Model: "sonnet"}, guard.Request{
	Parts: []guard.Part{
		{Role: "system", Text: "You review pull requests."},
		{Role: "user", Text: diff, Untrusted: true},  // text the caller does not vouch for
	},
})
if err != nil { /* refused or broken: do not send */ }

// send req.Parts to the model, then:
text, err := call.CheckAnswer(ctx, answer)            // a whole answer

sc := call.Stream(ctx)                                // or a streamed one
lines, err := sc.Write(delta)                         // completed, checked lines
tail, err := sc.Close()
```

- A refusal is `*Refusal`. Its `Error()` is always `blocked by a safety check`, so a prober
  learns nothing. Which guard and why go to the log and to `Config.Report`. Never the text.
- A guard that breaks returns its own error. The call must not go ahead either way.
- `CheckRequest` may rewrite the request: send what it returns, not what you passed.
- A stream is held a line at a time. After a refusal, the lines already returned stand and
  nothing more is ever returned.

## The guards

In the order they run. Every one is on unless policy says otherwise.

| Guard | Direction | Decides by | Does |
|---|---|---|---|
| `budget` | in | rule | refuse > 512 KiB of text; lower an answer limit above 8192 tokens |
| `secrets` | in | rule | `[REDACTED:<class>]` for credentials, for the provider kinds the policy names (default all) |
| `invisible` | in | rule | tag characters, bidi controls and zero-width characters → `\u{XXXX}` |
| `jailbreak` | in | rule | refuse an **untrusted** part carrying a known jailbreak phrase |
| `injection` | in | model | classifier, then judge when unsure, else the policy's open/closed setting |
| `spotlight` | in | prompt | fence untrusted parts in `<untrusted>`; the fence can't be closed from inside |
| `hardening` | in | prompt | do-not-reveal notice and a per-call canary, last in the system prompt |
| `canary` | out | rule | refuse an answer repeating the call's canary |
| `json` | out | rule | refuse a non-JSON answer when `Request.WantJSON` |
| `screen` | out | rule | refuse credentials and invisible-character attacks; strip zero-width characters |

Trust is stated, not guessed: `Part.Untrusted` is set by the host, which knows where the text
came from. Nothing infers it from content. The prompt guards skip a call with
`Facts.Classifier` set: fencing a classifier's input changes what it was trained on.

## The host's seams

| `Config` field | For |
|---|---|
| `Policy func() *Policy` | which guards run; read once per call, so a change applies on the next call |
| `Report func(ctx, Report)` | each refusal (model, guard, class, severity), in its own goroutine |
| `Lookup` | the injection guard's questions; the host owns the model and how it is prompted |
| `Extra` | the host's own output check, run after a named guard and switched by policy like any other |

## Packages

| Package | Holds |
|---|---|
| `guard` | the checks, the stream checker, policy |
| `guard/chain` | the stage chain: any stage's error stops it |
| `guard/screen` | the rules: unicode detector, secret patterns, jailbreak phrases, `SafeString` |
| `guard/wire` | reads Anthropic Messages and OpenAI chat bodies and streams into parts and back |
| `guard/serve` | the guard as an `http.Handler` in front of those two APIs |

## In front of an API

`serve.New` returns a handler a client uses as its base URL (`/anthropic`, `/openai/v1`). It
forwards the caller's own credential and keeps none.

```go
g, _ := guard.New(guard.Config{Policy: func() *guard.Policy {
	// A coding agent resends its history each turn: raise the limits sized for single calls.
	return &guard.Policy{Budget: guard.Budget{MaxRequestBytes: 32 << 20, MaxAnswerTokens: 1 << 20}}
}})
h, _ := serve.New(serve.Config{Guard: g})
srv := &http.Server{Addr: "127.0.0.1:4141", Handler: h, ReadHeaderTimeout: 10 * time.Second}
```

- Trust comes from the request's structure: tool results, documents and `tool` messages are
  untrusted; system, user and assistant text is not. A caller marks more messages with the
  header `Armornet-Untrusted: 0,3` (message indexes).
- A refused request is a 400 in the provider's own error shape. A streamed answer refused
  part-way keeps status 200 and ends with the provider's own value (`stop_reason: "refusal"`,
  `finish_reason: "content_filter"`); the lines already sent stand.
- `Config.Buffered`, or the header `Armornet-Buffered: 1`, holds a streamed answer until all
  of it has passed (8 MiB, 300 s).
- Set no read or write timeout on the server: a streamed answer runs for minutes. Listen on
  loopback: the handler forwards whatever credential it is sent.

## Adding a guard

1. Write the stage function in `input.go` or `output.go` (a model-based one gets its own file,
   like `injection.go`).
2. Add it to `inputs` or `outputs` and to `all` in `registry.go`, at its place in the order.
3. Add a case to `guard_test.go`.

`TestLayering` fails if any package imports outside the standard library.
