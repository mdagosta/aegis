.PHONY: list build test test-python check lint-sh fmt clean deny audit build-release

list: ## Show targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*## /\t/'

build: ## Debug build of the workspace
	cargo build --workspace

test: ## Run all tests (Rust, then the Python client's)
	cargo test --workspace
	$(MAKE) test-python

test-python: ## Python client tests (stdlib only)
	python3 -I -m unittest discover -s clients/python

check: ## fmt check + clippy (warnings are errors) + shellcheck + all tests
	cargo fmt --all --check
	cargo clippy --workspace --all-targets -- -D warnings
	$(MAKE) lint-sh
	$(MAKE) test

lint-sh: ## shellcheck every tracked shell script (*.sh)
	@command -v shellcheck >/dev/null || { echo "shellcheck is not installed: rebuild the dev container (make dev-up)"; exit 1; }
	git ls-files -z '*.sh' | xargs -0 shellcheck

fmt: ## Format the code
	cargo fmt --all

clean: ## Remove build output
	cargo clean

# Dependency checks: run when Cargo.lock changes. Both fetch the RustSec advisory database from GitHub.
deny: ## Dependencies: advisories, licenses, bans, sources (cargo-deny, deny.toml)
	cargo deny --locked check

audit: ## Dependencies: known vulnerabilities in Cargo.lock (cargo-audit)
	cargo audit --deny warnings

# Static x86_64 musl binaries for icarus. SQLite is C, so the build needs a C compiler for musl: zig
# (cargo-zigbuild, in the dev image) where it's installed, else musl-gcc (apt install musl-tools), which
# is how icarus builds its own (about 3 minutes there).
RELEASE_TARGET := x86_64-unknown-linux-musl
RELEASE_BINS := aegis-vault aegis-vault-admin
RELEASE_DIR := target/$(RELEASE_TARGET)/release

build-release: ## Static x86_64 musl release binaries (zig, else musl-gcc) in target/x86_64-unknown-linux-musl/release
	@if command -v zig >/dev/null; then \
		cargo zigbuild --locked --release --target $(RELEASE_TARGET) $(addprefix --bin ,$(RELEASE_BINS)); \
	elif command -v musl-gcc >/dev/null; then \
		CC_x86_64_unknown_linux_musl=musl-gcc cargo build --locked --release --target $(RELEASE_TARGET) \
			$(addprefix --bin ,$(RELEASE_BINS)); \
	else echo "neither zig nor musl-gcc: see the Dockerfile's zig note, or apt install musl-tools"; exit 1; fi
	@cd $(RELEASE_DIR) && ls -l $(RELEASE_BINS) && sha256sum $(RELEASE_BINS)

# Install the vault on icarus (docs/vault.md, "Prod"): binaries, users, the policy (etc/aegis/policy.toml,
# always: the repo's copy is the policy, so change it here, not on the box) and the unit. Run as yourself,
# not with sudo: each step that needs root asks sudo, and nothing is built as root (make build-release
# first). The policy is checked as root's 0644 copy (a checkout's own may be group-writable, which the vault
# refuses), against the box's users, before it replaces the old one. A running vault is restarted to pick
# everything up; one that isn't running is left stopped: systemctl enable --now aegis-vault (after
# docs/vault-unit-check.md's section A, the first time).
.PHONY: install-vault install-vault-key

install-vault: ## Install the vault's binaries, users, policy and unit on icarus; restart it if running (uses sudo)
	@[ "$$(id -u)" != 0 ] || { echo "run as yourself: each root step uses sudo"; exit 1; }
	@for b in $(RELEASE_BINS); do \
		[ -x $(RELEASE_DIR)/$$b ] || { echo "no $(RELEASE_DIR)/$$b: make build-release"; exit 1; }; done
	sudo install -d -m 0755 -o root -g root /etc/sysusers.d
	sudo install -m 0644 -o root -g root etc/sysusers.d/aegis-vault.conf /etc/sysusers.d/aegis-vault.conf
	sudo systemd-sysusers
	sudo install -m 0755 -o root -g root $(addprefix $(RELEASE_DIR)/,$(RELEASE_BINS)) /usr/local/bin/
	sudo install -d -m 0755 -o root -g root /etc/aegis
	sudo install -m 0644 -o root -g root etc/aegis/policy.toml /etc/aegis/policy.toml.new
	sudo aegis-vault check-policy --policy /etc/aegis/policy.toml.new \
		|| { sudo rm -f /etc/aegis/policy.toml.new; exit 1; }
	sudo mv /etc/aegis/policy.toml.new /etc/aegis/policy.toml
	sudo install -m 0644 -o root -g root etc/systemd/aegis-vault.service /etc/systemd/system/
	sudo systemctl daemon-reload
	sudo systemctl try-restart aegis-vault
	@sha256sum $(addprefix /usr/local/bin/,$(RELEASE_BINS))

# The master key as an encrypted credential. Refuses if one is already there. Leaves the plain key in
# /root/aegis-master-key for copying into 1Password; then: sudo shred -u /root/aegis-master-key
install-vault-key: ## Make the master key and its encrypted credential (once; uses sudo)
	@if sudo test -e /etc/credstore.encrypted/aegis-master-key; then \
		echo "/etc/credstore.encrypted/aegis-master-key exists: not replacing it"; exit 1; fi
	sudo aegis-vault keygen --out /root/aegis-master-key
	sudo systemd-creds encrypt --name=aegis-master-key /root/aegis-master-key \
		/etc/credstore.encrypted/aegis-master-key
	sudo chmod 0600 /etc/credstore.encrypted/aegis-master-key
	@echo "Copy /root/aegis-master-key into 1Password, then: sudo shred -u /root/aegis-master-key"

# The vault as a sidecar image for other projects' dev containers (docs/vault.md, "In a dev container").
# On the Mac host, where docker is. Builds this checkout's working tree; the image is labelled with its
# commit, and "-dirty" when the vault's files have uncommitted changes.
.PHONY: vault-image
vault-image: ## On the Mac: build the aegis-vault:dev sidecar image (etc/docker/aegis-vault)
	@[ ! -f /.dockerenv ] || { echo "vault-image runs on the Mac host, not in a container"; exit 1; }
	@revision="$$(git rev-parse --short=12 HEAD)"; \
	[ -z "$$(git status --porcelain -- Cargo.toml Cargo.lock crates etc/docker/aegis-vault)" ] || revision="$$revision-dirty"; \
	docker build -f etc/docker/aegis-vault/Dockerfile --label org.opencontainers.image.revision=$$revision \
		-t aegis-vault:dev . && echo "built aegis-vault:dev at $$revision"

# A vault for trying the CLI and the Python client, inside the dev container (dev-* targets are the
# container controls, run on the Mac). Everything is in dev/ (gitignored): master key, store, sockets, and
# a policy that makes you admin and reader of dev/example.
# In another shell: make vault-admin ARGS="set dev/example GREETING", then make vault-fetch.
.PHONY: vault-dev vault-admin vault-fetch
DEV_DIR := dev

vault-dev: ## Run a dev vault on dev/ (key, store, sockets, a policy naming you)
	@mkdir -p $(DEV_DIR) && chmod 700 $(DEV_DIR)
	@[ -f $(DEV_DIR)/master.key ] || cargo run -q --bin aegis-vault -- keygen --out $(DEV_DIR)/master.key
	@[ -f $(DEV_DIR)/policy.toml ] || { \
		printf '[admin]\nfull = ["%s"]\n\n[scope."dev/example"]\nallow_users = ["%s"]\n' \
			"$$(id -un)" "$$(id -un)" > $(DEV_DIR)/policy.toml; \
		chmod 644 $(DEV_DIR)/policy.toml; }
	cargo run -q --bin aegis-vault -- serve --policy $(DEV_DIR)/policy.toml --db $(DEV_DIR)/vault.db \
		--run-dir $(DEV_DIR)/run --master-key $(DEV_DIR)/master.key

vault-admin: ## aegis-vault-admin on the dev vault: make vault-admin ARGS="scopes"
	cargo run -q --bin aegis-vault-admin -- --socket $(DEV_DIR)/run/admin.sock $(ARGS)

vault-fetch: ## Fetch dev/example from the dev vault with the Python client (prints key names only)
	@python3 -I -c 'import sys; sys.path.insert(0, "clients/python"); import aegis_vault; \
		print(sorted(aegis_vault.fetch_scope("dev/example", socket_path="$(DEV_DIR)/run/read.sock")))'

# Dev container (on the Mac host; dev.sh refuses inside). See docs/dev-container.md.
# First time: dev-ssh-config, dev-up. After that: dev-up, dev-shell or ssh aegis-dev.
.PHONY: dev-build dev-up dev-push dev-shell dev-down dev-restart dev-ssh-config

dev-build: ## Build the dev container image only
	.devcontainer/dev.sh build

dev-up: ## Build if needed, start the dev container, seed its repo if empty, run setup
	.devcontainer/dev.sh up

dev-push: ## Push a branch into the dev container's repo (default: current). BRANCH=name for another
	.devcontainer/dev.sh push $(BRANCH)

dev-shell: ## Open a shell in the dev container
	.devcontainer/dev.sh shell

dev-down: ## Stop the dev container (data is kept)
	.devcontainer/dev.sh down

dev-restart: ## Restart the dev container: firewall and Claude policy re-read, no rebuild (ends its shells)
	.devcontainer/dev.sh restart

dev-ssh-config: ## Add "Host aegis-dev" to ~/.ssh/config so herdr can SSH into the container (once)
	.devcontainer/dev.sh ssh-config
