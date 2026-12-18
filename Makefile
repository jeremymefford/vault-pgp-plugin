.PHONY: build test race vet smoke linux fips-check
build:
	CGO_ENABLED=0 go build -trimpath -o bin/vault-pgp ./cmd/vault-pgp
	CGO_ENABLED=0 go build -trimpath -o bin/vault-plugin-secrets-pgp ./cmd/vault-plugin-secrets-pgp
test:
	go test ./...
race:
	go test -race ./...
vet:
	go vet ./...
smoke: build
	bash scripts/smoke.sh
linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/vault-pgp_linux_amd64 ./cmd/vault-pgp
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o bin/vault-pgp_linux_arm64 ./cmd/vault-pgp
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/vault-plugin-secrets-pgp_linux_amd64 ./cmd/vault-plugin-secrets-pgp
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o bin/vault-plugin-secrets-pgp_linux_arm64 ./cmd/vault-plugin-secrets-pgp
fips-check:
	GODEBUG=fips140=on go test -count=1 ./...
	GODEBUG=fips140=only go test -count=1 -run TestFIPSOnlyGuard ./internal/backend

.PHONY: raft interop checksums
raft: build
	python3 -I scripts/raft_test.py
interop:
	bash scripts/interop/run.sh
checksums: build linux
	cd bin && shasum -a 256 vault-* > SHA256SUMS

.PHONY: module-check
module-check:
	GOFIPS140=certified go test -count=1 ./internal/...

.PHONY: package verify-package performance upgrade
package:
	python3 -I -B scripts/package-release.py
verify-package:
	python3 -I -B scripts/package-release.py --verify
performance: build
	python3 -I -B scripts/performance.py
upgrade: build
	python3 -I -B scripts/upgrade.py

.PHONY: cluster-load dr
cluster-load: build
	python3 -I -B scripts/cluster_load.py

dr: build
	python3 -I -B scripts/replication.py dr

.PHONY: check-source
check-source:
	python3 -I -B scripts/check-source.py
	@test -z "$$(gofmt -l cmd internal pkg scripts)" || { gofmt -l cmd internal pkg scripts; exit 1; }
	python3 -I -B scripts/report.py >/dev/null
	python3 -I -B scripts/cluster_report.py >/dev/null
