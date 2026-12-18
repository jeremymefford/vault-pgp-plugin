package backend

import (
	"github.com/hashicorp/vault/sdk/logical"
	"regexp"
	"testing"
)

// Line numbers refer to section 10 of the approved design. Exercise each
// HTTP method independently. A registered path alone cannot satisfy another
// verb or guarantee behavior (covered by the corresponding workflow tests).
func TestApprovedRouteContract(t *testing.T) {
	b, _ := setup(t)
	paths := b.(*backend).Paths
	for _, want := range []struct {
		line int
		op   logical.Operation
		path string
	}{
		{689, read, "config"},
		{690, write, "config"},
		{691, read, "capabilities"},
		{692, read, "health"},
		{698, list, "keys"},
		{699, write, "keys/example"},
		{700, read, "keys/example"},
		{701, write, "keys/example/config"},
		{702, write, "keys/example/rotate"},
		{703, write, "keys/example/rotate-primary"},
		{704, write, "keys/example/expire"},
		{705, write, "keys/example/disable"},
		{706, write, "keys/example/enable"},
		{707, write, "keys/example/revoke"},
		{708, write, "keys/example/archive"},
		{709, write, "keys/example/destroy"},
		{710, read, "keys/example/versions"},
		{716, write, "inspect"},
		{717, write, "import/public/example"},
		{718, write, "import/private/example"},
		{719, write, "import/subkeys/example"},
		{720, write, "import/revocation/example"},
		{721, write, "import/update/example"},
		{722, read, "export/public/example"},
		{723, write, "export/private/example"},
		{724, write, "export/revocation/example"},
		{730, read, "keys/example/subkeys"},
		{731, write, "keys/example/subkeys"},
		{732, write, "keys/example/subkeys/example/revoke"},
		{733, write, "keys/example/subkeys/example/expire"},
		{734, read, "keys/example/identities"},
		{735, write, "keys/example/identities"},
		{736, write, "keys/example/identities/example/revoke"},
		{742, list, "keyrings"},
		{743, write, "keyrings/example"},
		{744, read, "keyrings/example"},
		{745, remove, "keyrings/example"},
		{746, write, "keyrings/example/members/example"},
		{747, remove, "keyrings/example/members/example"},
		{748, write, "keyrings/example/import"},
		{749, read, "keyrings/example/export"},
		{750, write, "keyrings/example/search"},
		{756, write, "encrypt/example"},
		{757, write, "decrypt/example"},
		{758, write, "sign/example"},
		{759, write, "verify/example"},
		{760, write, "encrypt-keyring/example"},
		{761, write, "decrypt-keyring/example"},
		{762, write, "sign-encrypt/example"},
		{763, write, "decrypt-verify/example"},
		{764, write, "reencrypt/example"},
		{765, write, "verify-keyring/example"},
		{773, list, "roles"},
		{774, write, "roles/example"},
		{775, read, "roles/example"},
		{776, remove, "roles/example"},
	} {
		count := 0
		for _, p := range paths {
			if regexp.MustCompile("^(?:"+p.Pattern+")$").MatchString(want.path) && p.Operations[want.op] != nil {
				count++
			}
		}
		if count != 1 {
			t.Errorf("line %d: %s %s has %d handlers", want.line, want.op, want.path, count)
		}
	}
}
