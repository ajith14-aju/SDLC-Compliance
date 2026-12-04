.PHONY: setup lint test catalog-validate run-engine build-extension eval

setup:
	python -m pip install --upgrade pip
	python -m pip install -e "engine[test]"
	pnpm install
	pre-commit install

lint:
	python -m ruff format engine
	python -m ruff check engine
	python -m mypy engine
	sdlc-catalog validate --catalog-root catalog
	opa test policies/rego
	conftest test --policy policies/catalog/draft catalog/draft
	@if find catalog/controls -maxdepth 1 -type f -name '*.yaml' -print -quit | grep -q .; then \
		conftest test --policy policies/catalog/main catalog/controls; \
	fi
	pnpm lint

test:
	sdlc-catalog validate --catalog-root catalog
	opa test policies/rego -v
	conftest test --policy policies/catalog/draft catalog/draft
	@if find catalog/controls -maxdepth 1 -type f -name '*.yaml' -print -quit | grep -q .; then \
		conftest test --policy policies/catalog/main catalog/controls; \
	fi
	python -m pytest engine/tests
	pnpm test

catalog-validate:
	sdlc-catalog validate --catalog-root catalog
	conftest test --policy policies/catalog/draft catalog/draft
	@if find catalog/controls -maxdepth 1 -type f -name '*.yaml' -print -quit | grep -q .; then \
		conftest test --policy policies/catalog/main catalog/controls; \
	fi

run-engine:
	python -m uvicorn app.main:app --app-dir engine --reload --host 127.0.0.1 --port 8000

build-extension:
	pnpm build

eval:
	python -m pytest evals
