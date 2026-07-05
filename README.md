# LinuxDLP

LinuxDLP, bağımsız olarak paketlenmiş iki bileşenden oluşur:

- `agent/` — Linux istemcilerde çalışan DLP agent uygulaması
- `server/` — merkezi yönetim, olay alma ve dashboard sunucusu

Ayrı paketler `packaging/agent` ve `packaging/server` içinde yer alır.

## Proje yapısı

- `agent/` - Agent uygulaması
- `server/` - Server uygulaması
- `packaging/agent` - Agent için Debian paket yapısı
- `packaging/server` - Server için Debian paket yapısı
- `scripts/install-agent.sh` - Agent kurulum scripti
- `scripts/install-server.sh` - Server kurulum scripti
- `Makefile` - `build-agent`, `build-server`, `deb-agent`, `deb-server` hedefleri

## Paketleme

Aşağıdaki komutlarla agent ve server ayrı ayrı derlenir ve paketlenir.

Agent derlemesi:

```bash
cd /home/ekici/Belgeler/Projeler/Linuxdlp
make deps-agent build-agent
```

Server derlemesi:

```bash
cd /home/ekici/Belgeler/Projeler/Linuxdlp
make deps-server build-server
```

Debian paketi oluşturma:

```bash
make deb-agent
make deb-server
```

Oluşan paketler:

- `dlp-agent_1.0.0_amd64.deb`
- `dlp-server_1.0.0_amd64.deb`

## Nasıl kurulur

### 1. Agent kurulumu

Agent kurulumunu iki yoldan yapabilirsiniz:

#### A. Script ile kurulum

```bash
sudo bash scripts/install-agent.sh /path/to/config.ini
```

Eğer `config.ini` yolu verilmezse script, `/etc/dlp-agent/config.ini` için varsayılan bir yapılandırma oluşturur.

#### B. Debian paketi ile kurulum

```bash
sudo dpkg -i dlp-agent_1.0.0_amd64.deb
```

Ardından:

```bash
sudo systemctl daemon-reload
sudo systemctl enable dlp-agent.service
sudo systemctl start dlp-agent.service
sudo journalctl -u dlp-agent -f
```

### 2. Server kurulumu

Server kurulumu da iki yoldan yapılabilir:

#### A. Script ile kurulum

```bash
sudo bash scripts/install-server.sh
```

Script, PostgreSQL, Redis, OpenSearch ve TLS ortamını otomatik kurmaya çalışır.

#### B. Debian paketi ile kurulum

```bash
sudo dpkg -i dlp-server_1.0.0_amd64.deb
```

Ardından:

```bash
sudo systemctl daemon-reload
sudo systemctl enable dlp-server.service
sudo systemctl start dlp-server.service
sudo journalctl -u dlp-server -f
```

## Notlar

- Agent ve server paketleri ayrı ayrı bağımsızdır. Agent sadece `agent/` ve `packaging/agent` ile ilgilidir.
- Server sadece `server/` ve `packaging/server` ile ilgilidir.
- `scripts/install-agent.sh` ve `scripts/install-server.sh` yükleme sürecini kolaylaştırır.
- Paketleme için `dpkg-deb` ve Debian tabanlı bir sistem gereklidir.
