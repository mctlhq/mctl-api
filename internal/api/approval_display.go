package api

import (
	"strconv"
	"time"

	"github.com/mctlhq/mctl-api/internal/workitems"
)

// How the approval pages print who asks and until when (mctl-api#1132).
// Presentation only: the ledger and the decision bindings do not read this.

// requesterLines names the requester first, with the principal kind, and
// keeps the full recorded subject on its own line for audit.
func requesterLines(a *workitems.ActionApprovalRequest) []string {
	name := a.ActorName
	if name == "" {
		name = a.RequestedBy
	}
	line := "Requested by: " + name
	if a.ActorKind != "" {
		line += " · " + a.ActorKind
	}
	if name == a.RequestedBy {
		return []string{line}
	}
	return []string{line, "Requester subject: " + a.RequestedBy}
}

// pageDate is the date as a page shows it; the shell finds this text to wrap
// it in a time element.
func pageDate(t time.Time) string {
	return t.UTC().Format("2 Jan 2006, 15:04 UTC")
}

// expiryText is pageDate with the distance from now, computed here so that
// the page needs no script.
func expiryText(t, now time.Time) string {
	d := t.Sub(now)
	past := d <= 0
	if past {
		d = -d
	}
	span := "less than a minute"
	for _, u := range []struct {
		name string
		size time.Duration
		from time.Duration
	}{{"day", 24 * time.Hour, 48 * time.Hour}, {"hour", time.Hour, 2 * time.Hour}, {"minute", time.Minute, time.Minute}} {
		if d >= u.from {
			n := int(d / u.size)
			span = strconv.Itoa(n) + " " + u.name
			if n != 1 {
				span += "s"
			}
			break
		}
	}
	if past {
		return pageDate(t) + " (" + span + " ago)"
	}
	return pageDate(t) + " (in " + span + ")"
}
