package scim

import (
	"strings"

	scimerr "github.com/elimity-com/scim/errors"
	"github.com/elimity-com/scim/filter"
	parser "github.com/scim2/filter-parser/v2"

	"github.com/ArmornetIO/axa/directory"
)

// eqFilter accepts only `attr eq "value"` on an attribute the directory
// indexes: values are sealed, so the store answers equality on a keyed hash
// and nothing else. Anything wider is invalidFilter, never silently widened
// to "everything".
func eqFilter(v *filter.Validator, allowed ...directory.FilterAttr) (directory.Filter, error) {
	if v == nil {
		return directory.Filter{}, nil
	}
	e, ok := v.GetFilter().(*parser.AttributeExpression)
	if !ok || e.Operator != parser.EQ || e.AttributePath.SubAttribute != nil {
		return directory.Filter{}, scimerr.ScimErrorInvalidFilter
	}
	value, ok := e.CompareValue.(string)
	if !ok {
		return directory.Filter{}, scimerr.ScimErrorInvalidFilter
	}
	for _, a := range allowed {
		if strings.EqualFold(e.AttributePath.AttributeName, string(a)) {
			return directory.Filter{Attr: a, Value: value}, nil
		}
	}
	return directory.Filter{}, scimerr.ScimErrorInvalidFilter
}
