.PHONY: contracts test lint check

contracts:
	python scripts/validate_contracts.py

test:
	python -m unittest discover -s tests

lint:
	ruff check .

check: contracts test lint
