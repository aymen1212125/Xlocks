.PHONY: setup test start stop status lists docker
XLOCKS ?= .venv/bin/xlocks
PY ?= .venv/bin/python

setup:
	./setup.sh

test:
	$(PY) -m pytest -q

start:
	$(XLOCKS) start -d

stop:
	$(XLOCKS) stop

status:
	$(XLOCKS) status

lists:
	$(XLOCKS) update-lists

docker:
	docker compose up -d --build
