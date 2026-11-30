// Package secrets hands secret values to proven callers on request.
//
// A Broker holds the only access to one or more upstream stores. For each
// request it checks the caller's grant, records the attempt, reads the value
// and records the outcome. A caller that may not read a secret and a caller
// asking for a secret that does not exist get the same refusal.
//
// The core uses only the standard library. Each cloud's Store is a nested
// module beside it (gcp/), so a host links only the clouds it uses.
package secrets
