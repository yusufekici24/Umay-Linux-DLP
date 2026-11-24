AGENT_VERSION  := $(strip $(shell cat agent/VERSION 2>/dev/null || echo 1.0.0))
SERVER_VERSION := $(strip $(shell cat server/VERSION 2>/dev/null || echo 1.0.0))
GO             ?= $(shell command -v go 2>/dev/null || echo $(HOME)/.local/go/bin/go)

BUILD_COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo "dev")
BUILD_DATE   := $(shell date -u +%Y-%m-%d)

AGENT_DEB_VERSION := $(AGENT_VERSION)+$(shell date -u +%Y%m%d).$(BUILD_COMMIT)

# -s -w: sembol/debug bilgisini at. -extldflags ...relro,now: cgo dış linkleme
# için tam RELRO + BIND_NOW (GOT'u salt-okunur yapar, ret2got'u zorlaştırır).
AGENT_LDFLAGS  := -s -w \
  -extldflags=-Wl,-z,relro,-z,now \
  -X github.com/linuxdlp/agent/internal/version.Major=$(word 1,$(subst ., ,$(AGENT_VERSION))) \
  -X github.com/linuxdlp/agent/internal/version.Minor=$(word 2,$(subst ., ,$(AGENT_VERSION))) \
  -X github.com/linuxdlp/agent/internal/version.Patch=$(word 3,$(subst ., ,$(AGENT_VERSION))) \
  -X github.com/linuxdlp/agent/internal/version.BuildCommit=$(BUILD_COMMIT) \
  -X github.com/linuxdlp/agent/internal/version.BuildDate=$(BUILD_DATE)

SERVER_LDFLAGS := -s -w \
  -X github.com/linuxdlp/server/internal/version.Major=$(word 1,$(subst ., ,$(SERVER_VERSION))) \
  -X github.com/linuxdlp/server/internal/version.Minor=$(word 2,$(subst ., ,$(SERVER_VERSION))) \
  -X github.com/linuxdlp/server/internal/version.Patch=$(word 3,$(subst ., ,$(SERVER_VERSION))) \
  -X github.com/linuxdlp/server/internal/version.BuildCommit=$(BUILD_COMMIT) \
  -X github.com/linuxdlp/server/internal/version.BuildDate=$(BUILD_DATE)

.PHONY: release-artifacts allbuild-agent build-server deps-agent deps-server deb-agent deb-server certs clean agent-keygen agent-sign version bump-agent bump-server bump

all: deps-agent deps-server build-agent build-server

# version: mevcut agent/server sürümlerini gösterir.
version:
	@echo "agent:  $(AGENT_VERSION)"
	@echo "server: $(SERVER_VERSION)"

# Sürümleme politikası: SemVer (MAJOR.MINOR.PATCH). Her yeni özellik/değişiklik
# devreye alınırken ilgili bileşenin sürümü bir artırılır (patch). Sürüm
# numarası agent/VERSION ve server/VERSION dosyalarında tutulur; build sırasında
# -ldflags ile binary'ye gömülür (internal/version) ve .deb sürümüne yansır.
#
#   make bump-agent    -> yalnızca agent patch +1  (örn. 1.0.1 -> 1.0.2)
#   make bump-server   -> yalnızca server patch +1
#   make bump          -> ikisi birden
#
# MINOR/MAJOR artışı için VERSION dosyasını elle düzenleyin (örn. büyük özellik
# seti veya geriye-uyumsuz değişiklik).
define bump_patch
	@v=$$(cat $(1)); \
	major=$$(echo $$v | cut -d. -f1); \
	minor=$$(echo $$v | cut -d. -f2); \
	patch=$$(echo $$v | cut -d. -f3); \
	new="$$major.$$minor.$$(expr $$patch + 1)"; \
	printf '%s\n' "$$new" > $(1); \
	echo "$(1): $$v -> $$new"
endef

bump-agent:
	$(call bump_patch,agent/VERSION)

bump-server:
	$(call bump_patch,server/VERSION)

bump: bump-agent bump-server

# DEB dizinleri 0755, grup/diğer yazma yok (umask 002 ortamlarında 775 sızmasın).
define fix_deb_perms
	find $(1) -type d -exec chmod 755 {} +
	chmod -R go-w $(1)
endef

deps-agent:
	cd agent && $(GO) mod tidy

deps-server:
	cd server && $(GO) mod tidy

build-agent:
	cd agent && CGO_ENABLED=1 GOOS=linux GOARCH=amd64 \
		$(GO) build -trimpath -buildmode=pie -ldflags="$(AGENT_LDFLAGS)" -o ../dlp-agent ./cmd/agent
	# Root yetkili dar güncelleme yardımcısı (O11): cgo'suz, statik; gömülü release
	# anahtarı için aynı updatesig paketini kullanır.
	cd agent && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		$(GO) build -trimpath -ldflags="-s -w" -o ../dlp-agent-updater ./cmd/dlp-agent-updater

# agent-keygen: auto-update için Ed25519 release anahtar çifti üretir. Public
# key agent'a gömülür (internal/updatesig/release_pubkey.pem), private key
# repo DIŞINA ($(RELEASE_KEY)) yazılır — repo GitHub'da paylaşıldığı için asla
# çalışma ağacında tutulmaz. Sonra agent'ı yeniden derleyin.
RELEASE_KEY ?= $(HOME)/.dlp-release/release_private_key.pem

agent-keygen:
	mkdir -p $(dir $(RELEASE_KEY)) && chmod 700 $(dir $(RELEASE_KEY))
	cd agent && $(GO) run ./tools/agentsign keygen --priv-out $(RELEASE_KEY)

# agent-sign: derlenmiş dlp-agent binary'sini imzalar. Çıktıdaki
# expected_sha256 + signature, sunucunun update komutuna konur.
agent-sign:
	cd agent && $(GO) run ./tools/agentsign sign \
		--key $(RELEASE_KEY) --version $(AGENT_VERSION) --binary ../dlp-agent

# license-keygen: müşteri lisanslarını imzalamak için Ed25519 anahtar çifti
# üretir. Public key sunucuya gömülür (internal/license/license_pubkey.pem),
# private key repo DIŞINA yazılır. Sonra sunucuyu yeniden derleyin.
LICENSE_KEY ?= $(HOME)/.dlp-release/license_private_key.pem

license-keygen:
	mkdir -p $(dir $(LICENSE_KEY)) && chmod 700 $(dir $(LICENSE_KEY))
	cd server && $(GO) run ./tools/licensegen keygen --priv-out $(LICENSE_KEY)

# license-issue: müşteri lisans dosyası üretir.
# Örnek: make license-issue CUSTOMER="Örnek A.Ş." EXPIRES=2027-12-31 MAX_AGENTS=100
license-issue:
	@test -n "$(CUSTOMER)" || (echo "HATA: CUSTOMER= zorunlu"; exit 1)
	@test -n "$(EXPIRES)" || (echo "HATA: EXPIRES=YYYY-AA-GG zorunlu"; exit 1)
	@test -n "$(MAX_AGENTS)" || (echo "HATA: MAX_AGENTS= zorunlu"; exit 1)
	cd server && $(GO) run ./tools/licensegen issue \
		--key $(LICENSE_KEY) --customer "$(CUSTOMER)" \
		--expires $(EXPIRES) --max-agents $(MAX_AGENTS) --out ../linuxdlp-lisans.lic
	@echo "Lisans dosyası: linuxdlp-lisans.lic"

build-server:
	cd server && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		$(GO) build -ldflags="$(SERVER_LDFLAGS)" -o ../dlp-server ./cmd/server

deb-agent: build-agent
	mkdir -p packaging/agent/usr/bin
	cp dlp-agent packaging/agent/usr/bin/dlp-agent
	chmod 755 packaging/agent/usr/bin/dlp-agent
	cp dlp-agent-updater packaging/agent/usr/bin/dlp-agent-updater
	chmod 755 packaging/agent/usr/bin/dlp-agent-updater
	mkdir -p packaging/agent/etc/dlp-agent/certs
	@if [ -n "$(SERVER)" ]; then \
		echo "Sunucudan CA sertifikası çekiliyor: $(SERVER)"; \
		scp root@$(SERVER):/etc/dlp-server/certs/ca.crt certs/ca.crt; \
		echo "CA sertifikası pakete dahil edildi (sunucudan alındı)."; \
	fi
	@if [ -f certs/ca.crt ]; then \
		cp certs/ca.crt packaging/agent/etc/dlp-agent/certs/ca.crt; \
		echo "CA sertifikası pakete dahil edildi."; \
	else \
		echo "HATA: certs/ca.crt bulunamadı."; \
		echo "Çözüm 1: make deb-agent SERVER=10.24.10.62  (sunucudan otomatik çeker)"; \
		echo "Çözüm 2: scp root@SUNUCU:/etc/dlp-server/certs/ca.crt certs/ca.crt"; \
		exit 1; \
	fi
	install -m 0600 deployments/setup.conf.example packaging/agent/etc/dlp-agent/setup.conf.example
	cp packaging/agent/lib/systemd/system/dlp-agent.service \
	   packaging/agent/lib/systemd/system/dlp-agent.service 2>/dev/null || true
	chmod 755 packaging/agent/DEBIAN/preinst packaging/agent/DEBIAN/postinst packaging/agent/DEBIAN/prerm
	$(call fix_deb_perms,packaging/agent)
	sed -i "s/^Version:.*/Version: $(AGENT_DEB_VERSION)/" packaging/agent/DEBIAN/control
	mkdir -p deb
	dpkg-deb --build --root-owner-group packaging/agent deb/dlp-agent_$(AGENT_DEB_VERSION)_amd64.deb
	@echo ""
	@echo "Agent paketi hazır: deb/dlp-agent_$(AGENT_DEB_VERSION)_amd64.deb"
	@echo ""
	@echo "Dağıtım için:"
	@echo "  1. install -m 0600 deployments/setup.conf.example setup.conf"
	@echo "  2. setup.conf dosyasını düzenleyin (SERVER_IP + ENROLLMENT_TOKEN)"
	@echo "  3. deb/dlp-agent_$(AGENT_DEB_VERSION)_amd64.deb dosyasını sunucuya kopyalayın:"
	@echo "       scp deb/dlp-agent_$(AGENT_DEB_VERSION)_amd64.deb root@SUNUCU:/opt/dlp-server/agent/dlp-agent.deb"
	@echo "  4. Web panelden: Ayarlar > Agent Dağıtımı > Paketi İndir"

deb-server: build-server
	# Derlenen binary'yi pakete kopyala — aksi halde .deb boş çıkar (service
	# /usr/bin/dlp-server bekler).
	mkdir -p packaging/server/usr/bin
	cp dlp-server packaging/server/usr/bin/dlp-server
	chmod 755 packaging/server/usr/bin/dlp-server
	# Web panelini pakete dahil et (service WorkingDirectory=/usr/share/dlp-server,
	# sunucu WEB_DIR varsayılanı web/dist → /usr/share/dlp-server/web/dist).
	@if [ -f server/web/dist/index.html ]; then \
		rm -rf packaging/server/usr/share/dlp-server/web; \
		mkdir -p packaging/server/usr/share/dlp-server/web; \
		cp -r server/web/dist packaging/server/usr/share/dlp-server/web/dist; \
		echo "Web paneli pakete dahil edildi."; \
	else \
		echo "UYARI: server/web/dist yok — 'cd web && npm run build' çalıştırın (panel pakete girmeyecek)."; \
	fi
	chmod 755 packaging/server/DEBIAN/postinst packaging/server/DEBIAN/prerm packaging/server/DEBIAN/postrm
	$(call fix_deb_perms,packaging/server)
	sed -i "s/^Version:.*/Version: $(SERVER_VERSION)/" packaging/server/DEBIAN/control
	mkdir -p deb
	dpkg-deb --build --root-owner-group packaging/server deb/dlp-server_$(SERVER_VERSION)_amd64.deb
	@echo "Server paketi hazır: deb/dlp-server_$(SERVER_VERSION)_amd64.deb"

deb: deb-agent deb-server

# release-artifacts: deb/*.deb için SHA256SUMS + Ed25519 imzası (SHA256SUMS.sig)
# ve CycloneDX SBOM (deb/sbom.cdx.json) üretir. Önce `make deb` çalışmış olmalı.
# İmza anahtarı REPO DIŞINDA durur: RELEASE_SIGN_KEY (Ed25519 PKCS8 PEM).
# Üretmek için: openssl genpkey -algorithm ED25519 -out <anahtar-yolu>
# Doğrulama: README.md "Release doğrulama".
RELEASE_SIGN_KEY ?= $(HOME)/.dlp-release/artifact_sign_key.pem

release-artifacts: build-server
	@test -f "$(RELEASE_SIGN_KEY)" || (echo "HATA: RELEASE_SIGN_KEY bulunamadı: $(RELEASE_SIGN_KEY)"; exit 1)
	@ls deb/*.deb >/dev/null 2>&1 || (echo "HATA: deb/*.deb yok; önce 'make deb'"; exit 1)
	cd deb && sha256sum *.deb > SHA256SUMS
	openssl pkey -in "$(RELEASE_SIGN_KEY)" -pubout -out deb/dlp-release.pub
	openssl pkeyutl -sign -inkey "$(RELEASE_SIGN_KEY)" -rawin -in deb/SHA256SUMS -out deb/SHA256SUMS.sig
	openssl pkeyutl -verify -pubin -inkey deb/dlp-release.pub -rawin -in deb/SHA256SUMS -sigfile deb/SHA256SUMS.sig
	@if [ -d web/node_modules ]; then (cd web && npm ls --all --json > ../deb/npm-ls.json || true); fi
	cd tools/sbom && $(GO) run . -name linuxdlp -version "$(SERVER_VERSION)" \
		-go ../../dlp-server $$([ -f ../../dlp-agent ] && echo -go ../../dlp-agent) \
		$$([ -s ../../deb/npm-ls.json ] && echo -npm ../../deb/npm-ls.json) > ../../deb/sbom.cdx.json
	@echo "Release çıktıları: deb/SHA256SUMS deb/SHA256SUMS.sig deb/dlp-release.pub deb/sbom.cdx.json"

certs:
	@mkdir -p certs
	openssl genrsa -out certs/ca.key 4096
	openssl req -new -x509 -days 3650 -key certs/ca.key -out certs/ca.crt \
		-subj "/CN=LinuxDLP CA/O=LinuxDLP/C=TR"
	openssl genrsa -out certs/server.key 2048
	openssl req -new -key certs/server.key -out certs/server.csr \
		-subj "/CN=dlp-server/O=LinuxDLP/C=TR"
	openssl x509 -req -days 365 -in certs/server.csr \
		-CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial \
		-out certs/server.crt
	openssl genrsa -out certs/jwt_private.pem 2048
	openssl rsa -in certs/jwt_private.pem -pubout -out certs/jwt_public.pem
	openssl genrsa -out certs/agent-example.key 2048
	openssl req -new -key certs/agent-example.key -out certs/agent-example.csr \
		-subj "/CN=agent-hostname/O=LinuxDLP/C=TR"
	openssl x509 -req -days 365 -in certs/agent-example.csr \
		-CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial \
		-out certs/agent-example.crt
	@echo "Sertifikalar certs/ dizininde oluşturuldu."

install-script:
	cat scripts/install-agent.sh

clean:
	rm -f packaging/agent/usr/bin/dlp-agent packaging/agent/usr/bin/dlp-agent-updater packaging/server/usr/bin/dlp-server
	rm -f packaging/agent/etc/dlp-agent/certs/ca.crt
	rm -f packaging/agent/etc/dlp-agent/setup.conf.example
	rm -f dlp-agent dlp-agent-updater dlp-server
	rm -rf deb/
	rm -rf certs/
