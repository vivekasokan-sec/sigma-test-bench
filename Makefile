.PHONY: verify lab image

verify:
	ruff check .
	ruff format --check .
	mypy
	pytest
	sigma-test-bench check --rules rules --samples samples --baseline baselines/sample-pack.json --strict
	sigma-test-bench regress --rules rules/linux --samples lab/samples/linux --baseline lab/baseline.json
	python3 scripts/public_corpus.py --check

lab:
	python3 lab/run_lab.py

image:
	docker build -t sigma-test-bench:0.1.0 .
