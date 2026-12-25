// Package loglist parses lists of transparency logs in the format specified by
// https://witness-network.org/log-list-format/.
package loglist

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
)

// Log is a log in a log list. The format has no URLs, so this is enough to
// verify a log's checkpoints, but not to find it.
type Log struct {
	// Verifier verifies the log's signatures on its checkpoints.
	Verifier note.Verifier

	// Origin is the first line of the log's checkpoints.
	Origin string

	// QPD is how many add-checkpoint requests the log may make per day.
	QPD int

	// Contact is how to reach the log's operator, in no particular format.
	Contact string
}

// Parse parses a log list.
//
// Any mistake is an error for the whole list, including keys of unknown types.
func Parse(data []byte) ([]Log, error) {
	const header = "logs/v0"
	var logs []Log
	origins := make(map[string]bool)
	var current Log
	previous := "" // the last line's key
	number := 0
	for line := range strings.Lines(string(data)) {
		number++
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if previous == "" {
			if line != header {
				return nil, fmt.Errorf("line %d: got %q, want the header %q", number, line, header)
			}
			previous = header
			continue
		}

		key, value, _ := strings.Cut(line, " ")
		if value == "" {
			return nil, fmt.Errorf("line %d: %q has no value", number, key)
		}
		// The order of lines is strict, and only the origin is optional.
		switch {
		case key == "vkey" && (previous == header || previous == "contact"):
			verifier, err := torchwood.NewLogVerifier(value)
			if err != nil {
				return nil, fmt.Errorf("line %d: parsing vkey: %w", number, err)
			}
			current = Log{Verifier: verifier, Origin: verifier.Name()}
		case key == "origin" && previous == "vkey":
			current.Origin = value
		case key == "qpd" && (previous == "vkey" || previous == "origin"):
			qpd, err := strconv.ParseInt(value, 10, 32)
			// Formatting it again checks for signs and leading zeroes.
			if err != nil || qpd < 1 || strconv.FormatInt(qpd, 10) != value {
				return nil, fmt.Errorf("line %d: invalid qpd %q", number, value)
			}
			current.QPD = int(qpd)
		case key == "contact" && previous == "qpd":
			current.Contact = value
			if origins[current.Origin] {
				return nil, fmt.Errorf("line %d: duplicate log with origin %q", number, current.Origin)
			}
			origins[current.Origin] = true
			logs = append(logs, current)
		default:
			return nil, fmt.Errorf("line %d: unexpected %q after %q", number, key, previous)
		}
		previous = key
	}
	switch previous {
	case "":
		return nil, errors.New("log list is empty")
	case header, "contact":
		return logs, nil
	default:
		return nil, fmt.Errorf("log list ends in the middle of a log, after %q", previous)
	}
}
