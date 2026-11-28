PYTHON ?= python3

.PHONY: build wheel test

build:
	$(PYTHON) -m build --no-isolation

wheel:
	$(PYTHON) -m build --wheel --no-isolation

test:
	$(PYTHON) -m pytest -q
