PYTHON ?= /usr/bin/python3

.PHONY: test scan digest status install uninstall

test:
	$(PYTHON) -m unittest discover -s tests -v

scan:
	$(PYTHON) -m rmm_watch scan

digest:
	$(PYTHON) -m rmm_watch digest

status:
	$(PYTHON) -m rmm_watch status

install:
	$(PYTHON) -m rmm_watch install-agent

uninstall:
	$(PYTHON) -m rmm_watch uninstall-agent
