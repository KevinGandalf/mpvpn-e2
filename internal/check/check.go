// Package check describes the results of the system check and the leak test.
package check

// States of a check.
const (
	OK      = "ok"
	Warn    = "warn"
	Bad     = "bad"
	Unknown = "unknown"
)

// Result is one line on the page.
type Result struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	State string `json:"state"`
	Text  string `json:"text"`
}
