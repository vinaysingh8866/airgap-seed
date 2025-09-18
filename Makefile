SHELL := /bin/sh

BIN := target/release/app
HASH := $(shell shasum -a 256 $(BIN) 2>/dev/null | awk '{print $$1}')

.PHONY: all build release clean hash docker-build verify ffi-all

all: build

build:
	cargo build --release --locked --frozen

release: build hash

hash:
	@echo "SHA256: $(HASH)"

verify:
	@$(BIN) --self-hash

docker-build:
	docker build -t pksec:release .

ffi-all: build
	# Node (napi-rs)
	cd node_binding && npm run --silent build
	node ffi/node/index.js | head -n 3
	# Python
	python3 ffi/python/demo.py | head -n 3
	# Go
	cd ffi/go && DYLD_LIBRARY_PATH=../../target/release go run . | head -n 3
	# C
	$(MAKE) -C ffi/c -s demo

clean:
	cargo clean
