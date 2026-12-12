# Sentinela

[🇧🇷 Português](README.md) \| [🇺🇸 English](README.en.md)

A dashboard for storing SSH access credentials for your servers,
validating each access when a server is registered, tracking who logged
in and when, and viewing each machine's security status.

Written in Go (dashboard and agent). The dashboard is a single binary
with the interface embedded; the agent is a static binary with no
dependencies.

![Infrastructure map in the dashboard](docs/mapa.png)

![Containers on a server in the map](docs/containers.png)

## How it works

``` text
browser ──HTTPS──> Caddy ──> dashboard (Go) ──SSH──> servers
                              ^
                               └──HTTPS (outbound only)── agent on each server, every 60 s
```

-   **Dashboard**: stores encrypted credentials, connects over SSH when
    requested (validate, install agent, open terminal/htop), and
    receives agent reports.
-   **Agent**: a systemd service on each server. It only makes outbound
    connections to the dashboard; it does not open a port or receive
    commands. If it fails to report for 3 minutes, the server is marked
    offline and an alert is generated.

## Installation (VPS with Docker)

``` sh
cp .env.example .env
openssl rand -base64 32        # paste the result into SENTINELA_MASTER_KEY in .env
nano .env                      # set DOMAIN (it must point to this machine)
docker compose up -d --build
docker compose logs sentinela | grep "código de configuração"
```

Open `https://YOUR_DOMAIN`, enter the code shown in the logs, and create
your password. Then enable two-factor authentication in **Settings**.

Keep a copy of `SENTINELA_MASTER_KEY` somewhere outside the server.
Without it, saved passwords and keys can no longer be decrypted.

### Installation with Docker Swarm and Traefik

For deployments that already have Traefik in front (this is how the
dashboard runs in production). Use a stack file like the one below,
replacing the domain and Traefik's external network.

``` yaml
services:
  app:
    image: sentinela:2.5.3
    env_file: /opt/sentinela/.env          # SENTINELA_MASTER_KEY (0600)
    environment:
      SENTINELA_PUBLIC_URL: https://panel.example.com
      SENTINELA_TRUST_PROXY: "1"
    volumes: [data:/data]
    networks: [proxy]
    deploy:
      labels:
        - traefik.enable=true
        - traefik.http.routers.sentinela.rule=Host(`panel.example.com`)
        - traefik.http.routers.sentinela.entrypoints=websecure
        - traefik.http.routers.sentinela.tls.certresolver=letsencrypt
        - traefik.http.services.sentinela.loadbalancer.server.port=8080
volumes: {data: {}}
networks: {proxy: {external: true}}
```

``` sh
docker build -t sentinela:2.5.3 .                      # on your machine, with the source code
docker save sentinela:2.5.3 | gzip | ssh SERVER 'gunzip | docker load'
ssh SERVER 'mkdir -p /opt/sentinela && umask 077 && \
  printf "SENTINELA_MASTER_KEY=%s\n" "$(openssl rand -base64 32)" > /opt/sentinela/.env'
# copy the stack file to /opt/sentinela/stack.yml and deploy:
ssh SERVER 'docker stack deploy -c /opt/sentinela/stack.yml --resolve-image never sentinela'
ssh SERVER 'docker service logs sentinela_app 2>&1 | grep "código de configuração"'
```

`SENTINELA_TRUST_PROXY=1` makes the dashboard use the visitor's real IP
address (proxy and Cloudflare headers). Enable it only if the dashboard
is not directly accessible without the proxy.

### Updating the dashboard

1.  Build a new image with a new tag (`sentinela:X.Y.Z`) and load it
    onto the server as shown above.
2.  Back up the current stack
    (`cp stack.yml stack.yml.bak-OLD_VERSION`), change the image tag,
    and run `docker stack deploy` again. With Compose:
    `git pull && docker compose up -d --build`.
3.  Check `docker service ps sentinela_app` (or `docker compose ps`). To
    roll back, use the saved stack. Data remains in the volume and is
    not changed by the version update.

Agents are updated through the dashboard: **Details → Connection and
credentials → Agent → Reinstall**.

### Backup and restore

Everything stored by the dashboard is in **one file**
(`/data/sentinela.json`, in the volume) plus the **master key**.
Credentials in the file are encrypted with this key: store the two in
separate locations.

``` sh
# backup
ssh SERVER 'cat /var/lib/docker/volumes/sentinela_data/_data/sentinela.json' > sentinela-YYYY-MM-DD.json
# restore (with the dashboard stopped or before starting it)
ssh SERVER 'docker volume create sentinela_data >/dev/null; umask 077; \
  cat > /var/lib/docker/volumes/sentinela_data/_data/sentinela.json' < sentinela-YYYY-MM-DD.json
```

To open the backup on a new server, `.env` must contain the **same**
`SENTINELA_MASTER_KEY`.

## Usage

**New server** --- enter the IP, port, username, and password or private
key. When saved, the dashboard:

1.  connects and authenticates (if it fails, nothing is saved and the
    reason is shown);
2.  pins the server identity (host key); if it changes later, the
    connection is rejected;
3.  installs the agent if the option is enabled (requires root or sudo);
4.  optionally installs the dashboard's own SSH key and stops storing
    your password.

**Main screen: infrastructure map** --- each server is a node, grouped
by network. Connections between them are displayed with an icon,
protocol, and port:

-   **solid line**: connection detected by the agent (with animated
    traffic);
-   **dotted line**: manually registered connection;
-   **dashed line**: connection over the internet, between different
    providers.

Drag nodes freely (their positions are saved). Use the mouse wheel to
zoom, drag the background to pan, and ⤢ to fit everything. The top bar
filters by network, and search finds servers by name, IP, or tag. The
eye icon at the top shows or hides all IP addresses (hidden by default).

**+ Add**:

-   **Server**: register a server using SSH as described above;
-   **Service**: an item the dashboard cannot access over SSH (managed
    database, Redis, Traefik, Cloudflare, API, GPU, Docker, etc.),
    displayed on the map only;
-   **Network**: name, type (edge/CDN, Swarm/K8s overlay, VPC, local
    network), color, and range;
-   **Connection**: select the source and destination, then enter the
    protocol and port.

Services, networks, connections, and positions are visual documentation
only; they do not change the servers. Machines discovered on the network
by agents but not registered appear with a `?`; their side panel has a
button to register them using the detected IP.

**Server side panel** (click a node) --- status, security score,
CPU/memory/disk, firewall, fail2ban, Docker, last SSH login, last
dashboard access, and connections. Buttons:

-   **Icons next to the address**: one copies the
    `ssh -p port user@host` command; the other copies the stored
    password (or private key). The password button asks for the
    dashboard password the first time and remains authorized for 5
    minutes; every copy is recorded in the history.
-   **Terminal** and **htop** in the browser (`top` is used if htop is
    not installed).
-   **Details**: security, firewall and ports, services, containers
    (with live logs), access history, blocked attempts, and the
    **Connection and credentials** tab described below.

![Server htop opened from the dashboard](docs/htop.png)

**Connection and credentials** (under Details) --- connection test,
credentials, and:

-   **People with access**: grants SSH access to another person, either
    as the server user or as a dedicated user without sudo. The
    dashboard can generate a key pair (the private key is shown only
    once and is not stored), or the person can provide their public key.
    Removing a person revokes only that person's access.
-   **SSH access**, in steps. Each step has protection against locking
    you out (if the dashboard cannot reconnect, the change is
    automatically reverted within 2 minutes):
    1.  dedicated dashboard key for the server;
    2.  allow the dashboard IP in the firewall and fail2ban (and remove
        the allowance);
    3.  key-only login, for root or all users (and re-enable password
        login);
    4.  change the SSH port;
    5.  allow SSH only from the dashboard and selected IPs (and reopen
        it to everyone). This step works with ufw only.

Steps 3--5 require the dashboard password and are available only after
step 1's key has been installed and a connection test has passed.

**Containers, Swarm, and Kubernetes** --- available in the server side
panel and under **Details → Containers**. To make changes, first enable
**Manage containers** for that server (the dashboard password is
required). When disabled, the dashboard is read-only.

-   **Containers**: start, stop, restart, pause, resume, and remove;
    live logs and usage (`docker logs -f` and `docker stats` in the
    browser terminal). Stop, restart, pause, and remove require the
    dashboard password; removal also requires typing the container name
    and is allowed only for stopped containers. Swarm service containers
    use service actions because Swarm would recreate the container.
-   **Protected containers**: the dashboard and Traefik are always
    protected (name or image matching `sentinela*`/`traefik*`). Each
    server also has its own list (exact name or prefix with `*`).
    Protected containers can be viewed but not stopped, removed, or
    changed.
-   **Environment variables**: names are masked; viewing a value
    requires the dashboard password and is recorded in the history.
    -   Swarm service: add, change, and remove variables
        (`docker service update`); **Undo** reverts the change.
    -   Compose project: edit the project's `.env` file with a preview
        of the changes (names only), a copy of the previous file, and
        optionally run `docker compose up -d` afterward. Projects
        started with `--env-file` are recognized.
-   **Swarm services**: scale (0--50 replicas; scaling down requires the
    password), restart (`update --force`), and undo (`rollback`).
-   **Images**: pull a tag and remove unused images (the dashboard
    previews what will be deleted and the disk space to be freed).
-   **Create container**: name, image, ports (bound to `127.0.0.1`
    unless "public" is selected), variables, restart policy, and
    network.
-   **New stack**: paste a `docker-compose.yml` and choose Compose or
    Swarm. A preview validates the file on the server
    (`docker compose config`, without deploying anything) and warns
    about settings that grant server access or expose ports externally
    (`privileged`, host networking, `docker.sock`, mounted directories,
    and ports bound to all interfaces). It rejects `build:`,
    `env_file:`, `extends:`, `include:`, and names already in use. Files
    are stored in `/opt/sentinela-stacks/<name>/`.
-   **Kubernetes** (`kubectl` or k3s on the server): deployments with
    replicas, images, and pods; scale, restart (`rollout restart`), undo
    (`rollout undo`), edit literal environment variables (values from
    Secrets/ConfigMaps are shown by name only), and view pod logs and
    open a pod shell in the terminal. `kube-*` namespaces are read-only.

Every action re-checks the current state on the server at execution time
(the container may have changed since the report) and is recorded in the
history.

**Security updates** --- the "N updates" notice on a server opens the
list of pending security packages (apt-based servers: Ubuntu and
Debian).

-   Packages that restart important components (Docker, containerd,
    kernel, SSH, systemd, databases, Redis, nginx) are unchecked by
    default, with an explanation.
-   **Apply** first simulates the installation (`apt-get -s`): if any
    package would be removed, it stops and warns; packages installed as
    dependencies are listed for confirmation.
-   After password confirmation, installation runs in the background on
    the server (`systemd-run`), so it continues if the connection drops.
    Configuration files are preserved, services and the server are not
    restarted, and free space in `/var` and `/boot` is checked first.
-   When finished, the dashboard shows the log, result, and services
    still using old libraries. If the system requires a reboot, it
    displays **Reboot pending** (rebooting is up to you).

**History** --- SSH logins recorded on each server (including logins
made outside the dashboard, with source IP), sessions opened through the
dashboard and their duration, alerts, and credential views. A login from
an IP never seen on that server generates an alert.

**Alerts** --- always available in the history and dashboard log. Alerts
can also be sent through **WhatsApp**, using papi-go (Settings →
WhatsApp notifications: address, instance, API key, and phone numbers),
and through Telegram if `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` are
set in `.env`. Each alert type can be enabled or disabled: server
offline/back online, SSH login from a new IP, IP blocked by the
dashboard, dashboard login, credential viewed, SSH change made through
the dashboard, server protection disabled (firewall, fail2ban, or SSH
accepting passwords again), disk usage above 90%, container actions
performed through the dashboard, and security updates started through
the dashboard.

## What the agent collects

  -----------------------------------------------------------------------
  Item                                Source
  ----------------------------------- -----------------------------------
  fail2ban: status, jails, banned IPs `fail2ban-client status`

  Firewall: type, status, policy,     `ufw`, `firewall-cmd`, `nft`,
  rules                               `iptables`

  Listening ports and processes       `ss -tulnp`

  Running services                    `systemctl list-units`

  Docker: containers, image, state,   `docker ps -a` and container labels
  ports, Compose projects             

  Swarm: services, replicas, image    `docker service ls` (manager only)

  Kubernetes: deployments, replicas,  `kubectl` or `k3s kubectl`
  pods                                

  Accepted SSH logins                 `journalctl` or
                                      `/var/log/auth.log`,
                                      `/var/log/secure`

  SSH configuration                   `sshd -T`

  Pending updates and reboot status   `apt-get -s upgrade` or
                                      `dnf check-update` (once per hour)

  CPU, memory, disk, load, uptime     `/proc`

  Rejected SSH logins (24 h, by IP)   `journalctl`/`auth.log`,
  and currently banned IPs            `fail2ban-client`

  Networks, private-network           `ip addr`, `ip neigh`, `ip route`,
  neighbors, routers, and connections `ss`
  to other servers                    
  -----------------------------------------------------------------------

Internet connections are included in reports only when the other
endpoint is a registered server (the dashboard sends the list of IPs to
the agent); visitors to your websites are never shown.

**Install, reinstall, and remove**: the agent is installed during server
registration (if selected), or later under **Details → Connection and
credentials → Agent → Install agent / Reinstall**. Reinstalling also
updates it to the dashboard's version. When deleting a server, leave
**Also uninstall the agent from the server** selected so the dashboard
removes the service and files. To remove it manually on the server:

``` sh
systemctl disable --now sentinela-agent && rm -rf /usr/local/bin/sentinela-agent /etc/systemd/system/sentinela-agent.service /etc/sentinela && systemctl daemon-reload
```

The agent runs as root because `ufw status`, `fail2ban-client`, and
`sshd -T` require it. To see exactly what it sends, run
`sentinela-agent -once`.

## Security score (0--100)

  -----------------------------------------------------------------------
  Check                                                         Deduction
  ------------------------------ ----------------------------------------
  No active firewall                                                   25

  No active fail2ban                                                   20

  SSH allows password login                                            15

  Sensitive port (MySQL,                   15 (5 if a firewall is active)
  PostgreSQL, Redis, MongoDB,    
  Docker API, etc.) listening on 
  all interfaces                 

  SSH allows root login with a                                         10
  password                       

  Pending security updates                                             10

  Reboot pending                                                        5
  -----------------------------------------------------------------------

Weights are defined in `internal/server/score.go`.

## Security decisions

-   Passwords, private keys, and the 2FA secret: AES-256-GCM with the
    master key, stored separately from the data file. Each value is
    bound to its server.
-   Dashboard password: PBKDF2-SHA256, 600,000 iterations. Five failed
    attempts block the IP for 10 minutes.
-   First access requires a code printed in the logs, preventing someone
    else from configuring the dashboard before you.
-   Each agent has its own token; the dashboard stores only its hash.
-   The terminal runs only fixed commands (shell, htop, docker
    logs/stats); container names are validated. The WebSocket accepts
    connections only from the same origin.
-   Agent data is rendered as text, never as HTML.
-   Viewing or copying a credential requires the dashboard password
    (confirmation remains valid for 5 minutes) and is recorded in the
    history.

Recommended: restrict dashboard access to your IP addresses (see the
commented example in `Caddyfile`) or place it behind a VPN. It
centralizes access to all your servers.

## Project status

Version 2.5 (dashboard) and 0.5.0 (agent), in production. Every change
affecting SSH or the firewall has been tested on a real Ubuntu 26.04 VM
(qemu, unprivileged), including automatic rollback if the dashboard
loses its connection during a change. The interface is tested in
headless Chromium with every release.

The dashboard tells Cloudflare not to rewrite the page
(`Cache-Control: no-transform`) and versions interface assets
(`app.js?v=<hash>`) so each release is served without stale cached
files.

Known limitations:

-   One administrator user.
-   Data is stored in a JSON file (`/data/sentinela.json`): sufficient
    for dozens of servers; teams or long histories may require migration
    to SQLite or PostgreSQL.
-   Keeps the latest 5,000 events and only the most recent report for
    each server (no historical charts).
-   The agent requires systemd.
-   Step 5 (SSH access restricted to the dashboard) works only with ufw.
-   The map shows connections opened in the last minute; an occasional
    connection may not appear at the time you look.

## Recovering 2FA without the phone

The `cmd/sentinela-2fa` tool generates the code using the master key and
data file:

``` sh
ssh my-server 'cat /path/to/volume/sentinela.json' | go run ./cmd/sentinela-2fa -key ./master-key
```

## Development

Requires Go 1.27+ (see `go.mod`) and internet access.

``` sh
make vendor        # downloads xterm.js and the QR-code generator from the CDN and verifies each file's hash
make run           # builds the dashboard and agents and starts http://localhost:8080
go test ./...      # tests run without a real server; scripts are tested against recorded outputs
go vet ./...
```

The `Dockerfile` performs the same process in two stages and also
verifies the CDN file hashes.

## Project structure

``` text
cmd/server          dashboard (main)
cmd/agent            agent (main)
cmd/sentinela-2fa    2FA code recovery
internal/server      API, vault, login/2FA, SSH, agent installation, terminal, alerts, score,
                     SSH hardening, access management, network map and map rendering
internal/agent       collectors
internal/report      report format (shared)
internal/web         interface (embedded HTML/CSS/JS; canvas.js is the main screen)
```

Dashboard environment variables: `SENTINELA_ADDR`, `SENTINELA_DATA`,
`SENTINELA_PUBLIC_URL`, `SENTINELA_MASTER_KEY`, `SENTINELA_AGENT_DIR`,
`SENTINELA_TRUST_PROXY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`.

## Author and support

Created by **Matheus Pastorini**.

-   Questions, suggestions, or partnerships: WhatsApp **+55 82
    98889-8565**
-   Found a bug or have an idea? Open an *issue*; improvements are
    welcome through *pull requests*.
-   Like the project? Leave a ⭐ on GitHub and share it.
-   Want to support development? **Pix: 82988898565**
