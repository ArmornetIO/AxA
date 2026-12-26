package directory

import "testing"

func TestIndexIsKeyedPerOrgAndPerAttribute(t *testing.T) {
	k1, k2 := []byte("key-one-0123456789abcdef01234567"), []byte("key-two-0123456789abcdef01234567")
	if index(k1, FilterUserName, " Dana@Example.com ") != index(k1, FilterUserName, "dana@example.com") {
		t.Error("userName is caseExact false: case and spaces must not matter")
	}
	if index(k1, FilterExternalID, "AbC") == index(k1, FilterExternalID, "abc") {
		t.Error("externalId is caseExact true")
	}
	if index(k1, FilterUserName, "x") == index(k1, FilterExternalID, "x") {
		t.Error("the same string in two attributes must not collide")
	}
	if index(k1, FilterUserName, "dana@example.com") == index(k2, FilterUserName, "dana@example.com") {
		t.Error("two orgs must index one email differently, or a leak links a person across tenants")
	}
}
