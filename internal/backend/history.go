package backend

// Removal is scoped to a replaced primary, never the current primary or
// an individual subkey. A single record write retires every generation
// referring to that fingerprint, without touching the public certificate.
func retirePrimary(r *request) (data, error) {
	current, old, err := r.generation()
	if err != nil {
		return nil, err
	}
	if current == old || current.State == "destroyed" || !r.has("revision") ||
		current.Revision != r.num("revision") || !matches(old.Fingerprint, r.str("expected_fingerprint")) {
		return nil, problem("retirement requires an old primary generation, matching fingerprint and current key revision")
	}
	if old.hasSecret() {
		old.dropSecret()
		old.Exportable = false
		old.State = "retired"
		old.Revision++
		if err := r.put("history/"+current.Name+"/"+old.Fingerprint, old); err != nil {
			return nil, err
		}
	}
	if err := r.collect(current.Name); err != nil {
		return nil, err
	}
	return data{"fingerprint": old.Fingerprint, "private_material_present": false}, nil
}

// Historical verification is separately authorized. It uses the last
// stored public record for the pinned primary, including all subkeys.
func verifyHistory(r *request) (data, error) {
	current, old, err := r.generation()
	if err != nil {
		return nil, err
	}
	if r.config.recoveryOnly(old.Profile) {
		return nil, restrictedProfile
	}
	if !r.has("generation") || r.num("generation") <= 0 || !matches(old.Fingerprint, r.str("expected_fingerprint")) ||
		(current.State != "active" && current.State != "archived") ||
		(old.State != "active" && old.State != "retired") || (r.config.pqSignatures() && !pq(old.Profile)) {
		return nil, problem("verification requires an eligible primary, generation and full fingerprint")
	}
	e, err := old.entity(false)
	if err != nil {
		return nil, err
	}
	t := &targets{composite: pq(old.Profile)}
	t.verifiers = append(t.verifiers, e)
	result, err := r.run("verify", t)
	if err != nil {
		return nil, err
	}
	result["key_state"] = old.State
	result["expired"] = old.metadata()["expired"]
	result["generation"] = r.num("generation")
	return policyResult(result, t), nil
}
