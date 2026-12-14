VENV := knowledge/.venv
PYTHON := $(VENV)/bin/python
PIP := $(VENV)/bin/pip
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
TARGET := knowledge/target/mpe-knowledge-$(VERSION).jar

.PHONY: knowledge-build knowledge-install knowledge-deploy knowledge-clean

$(VENV): knowledge/requirements.txt
	python3 -m venv $(VENV)
	$(PIP) install --upgrade pip
	$(PIP) install -r knowledge/requirements.txt

knowledge-build: $(VENV)  ## Build the knowledge JAR
	mkdir -p knowledge/target
	MPE_VERSION=$(VERSION) $(PYTHON) knowledge/build.py

knowledge-install: knowledge-build  ## Install JAR to ~/.m2 (for local iamlite dev)
	mvn install:install-file \
	  -Dfile=$(TARGET) \
	  -DgroupId=io.github.manetu \
	  -DartifactId=mpe-knowledge \
	  -Dversion=$(VERSION) \
	  -Dpackaging=jar

knowledge-deploy: knowledge-build  ## Deploy JAR to Clojars (CI only)
	mvn deploy:deploy-file \
	  -Dfile=$(TARGET) \
	  -DgroupId=io.github.manetu \
	  -DartifactId=mpe-knowledge \
	  -Dversion=$(VERSION) \
	  -Dpackaging=jar \
	  -DrepositoryId=clojars \
	  -Durl=https://repo.clojars.org/

knowledge-clean:
	rm -rf knowledge/target
