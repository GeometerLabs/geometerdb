.PHONY: test gates purity isolation layers licences words boundary bench-scoped pilot explore

CARGO_JOBS ?= 4

test:
	cargo test --workspace -j $(CARGO_JOBS)

purity:
	./scripts/check-core-purity.sh

isolation:
	./scripts/check-verify-isolation.sh

layers:
	python3 tools/layercheck/layercheck.py

licences:
	python3 tools/licensecheck/licensecheck.py

words:
	python3 tools/wordcheck/wordcheck.py

boundary:
	./scripts/check-open-source-boundary.sh

gates: purity isolation layers licences words boundary

bench-scoped:
	cargo run --release -j $(CARGO_JOBS) -p geometerdb-cli -- bench scoped-read --scales 1,10,100

pilot:
	cargo test -j $(CARGO_JOBS) -p geometerdb-cli --test billing_credit_pilot -- --nocapture

explore:
	cargo test --manifest-path explore-tests/Cargo.toml -j $(CARGO_JOBS) -- --nocapture
