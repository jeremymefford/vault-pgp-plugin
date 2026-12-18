package backend

import (
	"slices"
	"strings"
)

const restrictedProfile = problem("profile restricted to decryption and authorized export")

// A missing field on a pre-upgrade mount must acquire the safe default.
// Only a deliberate, non-nil JSON array can persist an empty denylist.
func (c config) recoveryOnly(profile string) bool {
	return slices.Contains(c.RecoveryOnlyProfiles, profile)
}

func validProfiles(profiles []string) bool {
	if len(profiles) > 4 {
		return false
	}
	for i, p := range profiles {
		if !pq(p) && p != "legacy-rsa" && p != "gnupg" || slices.Contains(profiles[:i], p) {
			return false
		}
	}
	return true
}

func parseRestricted(v any) ([]string, error) {
	var list []string
	switch raw := v.(type) {
	case []any:
		list = make([]string, len(raw))
		for i, x := range raw {
			p, ok := x.(string)
			if !ok {
				return nil, problem("expected a list of profile names")
			}
			list[i] = p
		}
	case []string:
		list = slices.Clone(raw)
	case string:
		list = strings.Split(raw, ",")
		for i := range list {
			list[i] = strings.TrimSpace(list[i])
		}
	}
	if list == nil || !validProfiles(list) {
		return nil, problem("expected distinct supported recovery-only profiles")
	}
	slices.Sort(list)
	return list, nil
}

func (r *request) keyView(k *key) data {
	out := k.metadata()
	out["recovery_only"] = r.config.recoveryOnly(k.Profile)
	out["policy_revision"] = r.config.Revision
	return out
}
