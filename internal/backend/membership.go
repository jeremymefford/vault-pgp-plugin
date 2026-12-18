package backend

import (
	"time"
)

type ringChange struct {
	Revision   int      `json:"revision"`
	At         int64    `json:"at"`
	Action     string   `json:"action"`
	Recipients []string `json:"recipient_fingerprints"`
}

func (g *ring) record(action string) {
	recipients := make([]string, 0, len(g.Recipients))
	for _, p := range g.Recipients {
		recipients = append(recipients, p.Fingerprint)
	}
	g.Changes = append(g.Changes, ringChange{g.Revision, time.Now().Unix(), action, recipients})
	if len(g.Changes) > 32 {
		g.Changes = g.Changes[len(g.Changes)-32:]
	}
}
func membershipHistory(r *request) (data, error) {
	g, err := r.loadRing(r.name)
	if err != nil {
		return nil, err
	}
	return data{"changes": g.Changes, "revision": g.Revision}, nil
}

// Staged identities are inert. Approval and an explicit member write are
// both required. An import cannot modify a live role's selected recipients.
func ringImport(r *request) (data, error) {
	var g ring
	path := "keyrings/" + r.name
	ok, err := r.get(path, &g)
	if err != nil {
		return nil, err
	}
	if err = r.checkRevision(g.Revision); err != nil {
		return nil, err
	}
	before := len(g.Staged)
	out, err := stageInto(r, &g)
	if err != nil {
		return nil, err
	}
	if !ok || before != len(g.Staged) {
		g.Revision++
		if !ok {
			g.ID = newRingID()
		}
		g.record("stage")
		if err = r.put(path, &g); err != nil {
			return nil, err
		}
	}
	out["revision"] = g.Revision
	return out, nil
}
