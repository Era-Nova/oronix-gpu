PYTHON ?= python3

.PHONY: help test validate catalog check-catalog clean

help:
	@echo "Era-Nova/oronix-gpu targets:"
	@echo "  make test           Run all Python unit and golden-fixture tests"
	@echo "  make validate       Validate rules/, recipes/, state/, and golden device fixtures"
	@echo "  make catalog        Regenerate catalog/v2/index.json and catalog/v2/rules-seed.json"
	@echo "  make check-catalog  Verify catalog/v2/ outputs match current rules & state (no drift)"
	@echo "  make clean          Remove temporary caches and build outputs"

test:
	$(PYTHON) -m unittest discover -s tests -p 'test_*.py' -v

validate:
	$(PYTHON) scripts/build_catalog.py --validate-only
	$(PYTHON) scripts/match_device.py --fixtures tests/device_fixtures.json

catalog:
	$(PYTHON) scripts/build_catalog.py

check-catalog:
	$(PYTHON) scripts/build_catalog.py --check

clean:
	rm -rf work dist out tmp __pycache__ scripts/__pycache__ tests/__pycache__
