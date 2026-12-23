.PHONY: all cpp rust frontend python verify clean

PATH := /opt/homebrew/bin:/Users/aleco9/.nvm/versions/node/v24.15.0/bin:/Users/aleco9/.local/bin:$(PATH)

all: verify

cpp:
	cmake -S native -B build/native -DCMAKE_BUILD_TYPE=Release
	cmake --build build/native --config Release
	ctest --test-dir build/native --output-on-failure -C Release

rust:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings
	cargo test --workspace

frontend:
	cd desktop && npm ci && npm run typecheck && npm run lint && npm test && npm run build

python:
	cd python-forensics && uv sync --dev && uv run ruff check . && uv run pytest -v

verify: cpp rust frontend python

clean:
	rm -rf build target desktop/dist desktop/src-tauri/target python-forensics/.pytest_cache
