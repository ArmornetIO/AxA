package guard

import "slices"

// Injection names the models the injection guard asks.
type Injection struct {
	Classifier string `yaml:"classifier"`
	Judge      string `yaml:"judge"`
	// Closed refuses an untrusted message when no classifier is named, or the
	// classifier abstains with no judge to ask; open (the default) lets it by.
	Closed bool `yaml:"closed"`
}

// Budget is the size limits of the budget guard. A zero field is the
// module's default.
type Budget struct {
	MaxRequestBytes int
	MaxAnswerTokens int
}

// Policy is which guards run and how the configurable ones behave.
type Policy struct {
	// Guards switches guards off by name; a name not present is on.
	Guards    map[string]bool
	Injection Injection
	// SecretsProviders are the provider kinds whose requests have
	// credentials removed; empty is every kind.
	SecretsProviders []string
	Budget           Budget
}

// On reports whether the named guard runs. A nil policy runs every guard.
func (p *Policy) On(name string) bool {
	if p == nil {
		return true
	}
	v, ok := p.Guards[name]
	return !ok || v
}

func (p *Policy) injection() Injection {
	if p == nil {
		return Injection{}
	}
	return p.Injection
}

func (p *Policy) secretsFor(kind string) bool {
	return p == nil || len(p.SecretsProviders) == 0 || slices.Contains(p.SecretsProviders, kind)
}

func (p *Policy) budget() Budget {
	b := Budget{MaxRequestBytes: MaxRequestBytes, MaxAnswerTokens: MaxAnswerTokens}
	if p != nil && p.Budget.MaxRequestBytes > 0 {
		b.MaxRequestBytes = p.Budget.MaxRequestBytes
	}
	if p != nil && p.Budget.MaxAnswerTokens > 0 {
		b.MaxAnswerTokens = p.Budget.MaxAnswerTokens
	}
	return b
}
