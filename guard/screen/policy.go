package screen

// Policy is an ordered set of screening rules plus how their Findings resolve to
// Actions. Resolution is declarative: a Finding is rejected when its severity is
// at or above RejectAt, stripped when at or above StripAt (and below RejectAt),
// otherwise kept. Override lets a Policy pin a specific Finding class to an
// Action regardless of severity (e.g. always reject "secret").
type Policy struct {
	Rules     []Rule
	StripAt   Severity
	RejectAt  Severity
	Override  map[string]Action
	MaxStrips int // 0 = unlimited

	// Input descriptors passed through to every rule.
	Kind   Kind
	Lang   string
	Source string
}

// action resolves a single Finding to an Action under p.
func (p Policy) action(f Finding) Action {
	if a, ok := p.Override[f.Class]; ok {
		return a
	}
	if f.Severity >= p.RejectAt {
		return Reject
	}
	if f.Severity >= p.StripAt {
		return Strip
	}
	return Keep
}

// LLMOutput is the default policy for model-derived free text (a Thought, a
// terminal text answer). Invisible-char / bidi attacks (SevCritical) and any
// detected secret are rejected; lesser findings are stripped.
func LLMOutput() Policy {
	return Policy{
		Rules:    []Rule{NewUnicodeRule(), NewSecretRule(), NewJailbreakRule()},
		StripAt:  SevLow,
		RejectAt: SevCritical,
		Override: map[string]Action{classSecret: Reject},
		Source:   "llm",
	}
}

// GuardOutput is the policy every model answer passes at the provider seam
// (engine/guard). No jailbreak rule: its phrases are ordinary in answers.
// Homoglyphs and fullwidth letters are kept: they are letters in other
// scripts. Secrets and the invisible-character attacks a person can't see
// are rejected; zero-width characters are removed.
func GuardOutput() Policy {
	return Policy{
		Rules:    []Rule{NewUnicodeRule(), NewSecretRule()},
		StripAt:  SevCritical,
		RejectAt: SevCritical,
		Override: map[string]Action{
			classSecret:              Reject,
			string(AttackTagChars):   Reject,
			string(AttackBidi):       Reject,
			string(AttackZeroWidth):  Strip,
			string(AttackHomoglyph):  Keep,
			string(AttackFullwidth):  Keep,
			string(AttackSuspicious): Keep,
		},
		Source: "llm",
	}
}

// PeerText is the policy for free text arriving from another agent over a Line.
func PeerText() Policy {
	p := LLMOutput()
	p.Source = "peer"
	return p
}

// CodePolicy is the policy for code payloads, screened with a language-aware tokenizer.
func CodePolicy(lang string) Policy {
	return Policy{
		Rules:    []Rule{NewUnicodeRule(), NewSecretRule()},
		StripAt:  SevMedium,
		RejectAt: SevCritical,
		Override: map[string]Action{classSecret: Reject},
		Kind:     Code,
		Lang:     lang,
		Source:   "llm",
	}
}
