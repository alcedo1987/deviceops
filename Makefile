# Local builds only. Release signing and uploads are outside these targets.
.PHONY: build web web-sync cli server agent test all check dev
PYTHON ?= python3
RUN ?= local-$(shell date +%Y%m%d-%H%M%S)
export RUN

build: web
	$(PYTHON) -B scripts/web_assets.py check
	$(PYTHON) -B scripts/pair-ci.py server

web:
	$(PYTHON) -B scripts/web_assets.py prepare
	cd web && node build.mjs

web-sync:
	$(PYTHON) -B scripts/web_assets.py prepare
	$(PYTHON) -B scripts/web_assets.py sync

dev: web
	cd web && node dev.mjs

cli server agent:
	$(PYTHON) -B scripts/pair-ci.py $@

check:
	$(PYTHON) -B scripts/pair-ci.py check --preview

test:
	$(PYTHON) -B scripts/pair-ci.py test --preview

all:
	$(PYTHON) -B scripts/pair-ci.py build --run "$$RUN"
