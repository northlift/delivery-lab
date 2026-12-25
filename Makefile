PYTHON ?= python3.12

.PHONY: test lab-doctor lab-up lab-e2e lab-down

test:
	$(PYTHON) -m unittest discover -s tests -p 'test_lab_*.py'

lab-doctor:
	$(PYTHON) lab/labctl.py doctor --json

lab-up:
	$(PYTHON) lab/labctl.py up

lab-e2e:
	$(PYTHON) lab/labctl.py e2e

lab-down:
	$(PYTHON) lab/labctl.py down
