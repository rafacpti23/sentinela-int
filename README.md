[🇧🇷 Português](README.md) \| [🇺🇸 English](README.en.md)

# Sentinela

Painel para guardar os acessos SSH dos seus servidores, validar cada
acesso no cadastro, acompanhar quem entrou e quando, e ver a situação de
segurança de cada máquina.

Escrito em Go (painel e agente). O painel é um binário único com a
interface embutida; o agente é um binário estático sem dependências.

![Mapa da infraestrutura no painel](docs/mapa.png)

![Containers de um servidor no mapa](docs/containers.png)

## Como funciona

     navegador ──HTTPS──> Caddy ──> painel (Go) ──SSH──> servidores
                                       ^
                                       └──HTTPS (só saída)── agente em cada servidor, a cada 60 s

-   **Painel**: guarda as credenciais cifradas, conecta por SSH quando
    você pede (validar, instalar agente, abrir terminal/htop) e recebe
    os relatórios dos agentes.
-   **Agente**: serviço systemd em cada servidor. Só faz conexões de
    saída para o painel; não abre porta e não recebe comandos. Se ficar
    3 minutos sem enviar, o servidor é marcado como fora do ar e sai um
    alerta.

## Instalação (VPS com Docker)

``` sh
cp .env.example .env
openssl rand -base64 32        # cole o resultado em SENTINELA_MASTER_KEY no .env
nano .env                      # preencha DOMAIN (precisa apontar para esta máquina)
docker compose up -d --build
docker compose logs sentinela | grep "código de configuração"
```

Abra `https://SEU_DOMINIO`, informe o código que apareceu no log e crie
a senha. Depois ative a verificação em duas etapas em **Configurações**.

Guarde uma cópia da `SENTINELA_MASTER_KEY` fora do servidor. Sem ela, as
senhas e chaves salvas não podem mais ser abertas.

### Instalação com Docker Swarm e Traefik

Para quem já tem um Traefik na frente (é como o painel roda em
produção). Use um arquivo de stack como o abaixo, trocando o domínio e a
rede externa do Traefik.

``` yaml
services:
  app:
    image: sentinela:2.5.3
    env_file: /opt/sentinela/.env          # SENTINELA_MASTER_KEY (0600)
    environment:
      SENTINELA_PUBLIC_URL: https://painel.exemplo.com.br
      SENTINELA_TRUST_PROXY: "1"
    volumes: [data:/data]
    networks: [proxy]
    deploy:
      labels:
        - traefik.enable=true
        - traefik.http.routers.sentinela.rule=Host(`painel.exemplo.com.br`)
        - traefik.http.routers.sentinela.entrypoints=websecure
        - traefik.http.routers.sentinela.tls.certresolver=letsencrypt
        - traefik.http.services.sentinela.loadbalancer.server.port=8080
volumes: {data: {}}
networks: {proxy: {external: true}}
```

``` sh
docker build -t sentinela:2.5.3 .                      # na sua máquina, com o código
docker save sentinela:2.5.3 | gzip | ssh SERVIDOR 'gunzip | docker load'
ssh SERVIDOR 'mkdir -p /opt/sentinela && umask 077 && \
  printf "SENTINELA_MASTER_KEY=%s\n" "$(openssl rand -base64 32)" > /opt/sentinela/.env'
# copie a stack para /opt/sentinela/stack.yml e suba:
ssh SERVIDOR 'docker stack deploy -c /opt/sentinela/stack.yml --resolve-image never sentinela'
ssh SERVIDOR 'docker service logs sentinela_app 2>&1 | grep "código de configuração"'
```

`SENTINELA_TRUST_PROXY=1` faz o painel usar o IP real do visitante
(cabeçalhos do proxy e da Cloudflare); só ligue se o painel não for
acessível direto, sem o proxy.

### Atualizar o painel

1.  Gere a imagem nova com outra tag (`sentinela:X.Y.Z`) e carregue no
    servidor como acima.
2.  Guarde a stack atual (`cp stack.yml stack.yml.bak-VERSAO_ANTERIOR`),
    troque a tag da imagem e rode o `docker stack deploy` de novo. No
    compose: `git pull && docker compose up -d --build`.
3.  Confira `docker service ps sentinela_app` (ou `docker compose ps`).
    Para voltar, use a stack guardada. Os dados ficam no volume e não
    mudam com a troca de versão.

Os agentes se atualizam pelo painel: **Detalhes → Conexão e credenciais
→ Agente → Reinstalar**.

### Backup e restauração

Tudo o que o painel guarda está em **um arquivo**
(`/data/sentinela.json`, no volume) mais a **chave mestra**. As
credenciais dentro do arquivo são cifradas com essa chave: guarde os
dois, em lugares diferentes.

``` sh
# backup
ssh SERVIDOR 'cat /var/lib/docker/volumes/sentinela_data/_data/sentinela.json' > sentinela-AAAA-MM-DD.json
# restauração (com o painel parado ou antes de subir)
ssh SERVIDOR 'docker volume create sentinela_data >/dev/null; umask 077; \
  cat > /var/lib/docker/volumes/sentinela_data/_data/sentinela.json' < sentinela-AAAA-MM-DD.json
```

Para abrir o backup num servidor novo, o `.env` precisa ter a **mesma**
`SENTINELA_MASTER_KEY`.

## Uso

**Novo servidor** --- informe IP, porta, usuário e senha ou chave
privada. Ao salvar, o painel:

1.  conecta e autentica (se falhar, nada é salvo e o motivo aparece na
    tela);
2.  fixa a identidade (host key) do servidor; se ela mudar depois, a
    conexão é recusada;
3.  instala o agente, se a opção estiver marcada (precisa de root ou
    sudo);
4.  opcionalmente instala a chave SSH do próprio painel e deixa de
    guardar a sua senha.

**Tela principal: mapa da infraestrutura** --- cada servidor é um nó,
agrupado pela rede em que está. As ligações entre eles aparecem com
ícone, protocolo e porta:

-   **linha contínua**: conexão detectada pelo agente (com tráfego
    animado);
-   **pontilhada**: conexão cadastrada à mão;
-   **tracejada**: passa pela internet, entre provedores diferentes.

Arraste os nós livremente (a posição fica salva). Roda do mouse dá zoom,
arrastar o fundo move o mapa e ⤢ encaixa tudo. A barra de cima filtra
por rede, e a busca acha por nome, IP ou tag. O olho no topo mostra ou
esconde todos os IPs (ocultos por padrão).

**+ Adicionar**:

-   **Servidor**: o cadastro com SSH descrito acima;
-   **Serviço**: algo que o painel não acessa por SSH (banco gerenciado,
    Redis, Traefik, Cloudflare, API, GPU, Docker...), só para aparecer
    no mapa;
-   **Rede**: com nome, tipo (borda/CDN, overlay Swarm/K8s, VPC, rede
    local), cor e faixa;
-   **Conexão**: clique na origem e no destino e informe protocolo e
    porta.

Serviços, redes, conexões e posições são só desenho e documentação: nada
disso altera os servidores. Máquinas que os agentes veem na rede e não
estão cadastradas aparecem com "?", e o painel lateral delas tem o botão
para cadastrar já com o IP.

**Painel lateral do servidor** (clique no nó) --- status, nota de
segurança, CPU/memória/disco, firewall, fail2ban, Docker, último login
SSH, último acesso pelo painel e as conexões. Botões:

-   **ícones ao lado do endereço**: um copia o comando
    `ssh -p porta usuario@host`, o outro copia a senha (ou a chave
    privada) guardada. O da senha pede a senha do painel na primeira vez
    e vale por 5 minutos; cada cópia fica no histórico;
-   **Terminal** e **htop** no navegador (usa `top` se o htop não
    estiver instalado);
-   **Detalhes**: segurança, firewall e portas, serviços, containers
    (com logs ao vivo), histórico de acessos, tentativas bloqueadas e a
    aba **Conexão e credenciais** (abaixo).

![htop de um servidor aberto pelo painel](docs/htop.png)

**Conexão e credenciais** (em Detalhes) --- teste de conexão,
credenciais e:

-   **Pessoas com acesso**: dá acesso SSH a outra pessoa, como o usuário
    do servidor ou num usuário próprio sem sudo. A chave pode ser gerada
    pelo painel (a privada é entregue uma única vez e não fica guardada)
    ou colada pela pessoa (só a pública). Remover tira só o acesso
    daquela pessoa;
-   **Acesso SSH**, em passos, cada um com proteção contra ficar sem
    acesso (se o painel não conseguir entrar de novo, a mudança volta
    sozinha em até 2 minutos):
    1.  chave exclusiva do painel para o servidor;
    2.  liberar o IP do painel no firewall e no fail2ban (e remover a
        liberação);
    3.  login só por chave, para o root ou para todos (e reativar o
        login por senha);
    4.  trocar a porta do SSH;
    5.  SSH só para o painel e IPs escolhidos (e reabrir para todos). Só
        com ufw.

As ações dos passos 3 a 5 pedem a senha do painel e só aparecem depois
da chave do passo 1 e de um teste de conexão aprovado.

**Containers, Swarm e Kubernetes** --- no painel lateral e em **Detalhes
→ Containers**. Para mexer em qualquer coisa, ligue antes **Gerenciar
containers** no servidor (pede a senha do painel); desligado, o painel
só mostra.

-   **Containers**: iniciar, parar, reiniciar, pausar, retomar e
    remover; logs e uso ao vivo (`docker logs -f` e `docker stats` no
    terminal do navegador). Parar, reiniciar, pausar e remover pedem a
    senha; remover pede também o nome digitado e só vale para container
    parado. Containers de serviço Swarm usam as ações do serviço (o
    Swarm recriaria o container).
-   **Containers protegidos**: o painel e o Traefik são sempre
    protegidos (nome ou imagem `sentinela*`/`traefik*`). Cada servidor
    tem ainda sua lista (nome exato ou prefixo com `*`): protegido pode
    ser visto, mas não parado, removido ou alterado.
-   **Variáveis de ambiente**: os nomes aparecem mascarados; ver um
    valor pede a senha e fica no histórico.
    -   Serviço Swarm: adicionar, alterar e remover
        (`docker service update`); **Desfazer** volta.
    -   Projeto compose: edita o `.env` do projeto com prévia das
        mudanças (só os nomes), cópia do arquivo anterior e, se quiser,
        `docker compose up -d` em seguida. Projetos subidos com
        `--env-file` são reconhecidos.
-   **Serviços Swarm**: escalar (0 a 50 réplicas; reduzir pede a senha),
    reiniciar (`update --force`) e desfazer (`rollback`).
-   **Imagens**: baixar uma tag e limpar imagens sem uso (mostra antes o
    que será apagado e o espaço liberado).
-   **Criar container**: nome, imagem, portas (só `127.0.0.1` a menos
    que marque "pública"), variáveis, política de reinício e rede.
-   **Nova stack**: cole um `docker-compose.yml` e escolha compose ou
    Swarm. A prévia valida o arquivo no servidor
    (`docker compose config`, sem subir nada) e avisa do que dá acesso
    ao servidor ou abre porta para fora (privileged, rede do host,
    `docker.sock`, pastas montadas, portas em todas as interfaces).
    Recusa `build:`, `env_file:`/`extends:`/`include:` e nomes já
    usados. Os arquivos ficam em `/opt/sentinela-stacks/<nome>/`.
-   **Kubernetes** (kubectl ou k3s no servidor): deployments com
    réplicas, imagem e pods; escalar, reiniciar (`rollout restart`),
    desfazer (`rollout undo`), editar variáveis literais (as que vêm de
    Secret/ConfigMap só aparecem pelo nome) e, no terminal, logs e shell
    do pod. Namespaces `kube-*` são só leitura.

Toda ação confere de novo no servidor, na hora, o que o relatório
mostrava (o container pode ter mudado) e fica no histórico.

**Atualizações de segurança** --- o aviso "N atualizações" no servidor
abre a lista dos pacotes de segurança pendentes (servidores com apt:
Ubuntu e Debian).

-   Pacotes que reiniciam algo importante (Docker, containerd, kernel,
    SSH, systemd, bancos, Redis, nginx) vêm desmarcados, com o motivo.
-   **Aplicar** primeiro ensaia a instalação (`apt-get -s`): se algum
    pacote tivesse de ser removido, para e avisa; os que entram por
    dependência aparecem na confirmação.
-   Confirmada a senha, instala em segundo plano no servidor
    (`systemd-run`): se a conexão cair, continua. Mantém os arquivos de
    configuração, não reinicia serviços nem o servidor e confere o
    espaço livre em `/var` e `/boot` antes.
-   Ao terminar, mostra o log, o resultado e os serviços que ainda usam
    bibliotecas antigas; se o sistema pedir reinício, aparece o aviso
    **Reinício pendente** (reiniciar é com você).

**Histórico** --- logins SSH registrados em cada servidor (inclusive os
feitos fora do painel, com IP de origem), sessões abertas pelo painel
com duração, alertas e exibições de credenciais. Login vindo de um IP
nunca visto naquele servidor gera alerta.

**Alertas** --- sempre no histórico e no log do painel. Também por
**WhatsApp**, via papi-go (Configurações → Avisos por WhatsApp:
endereço, instância, API key e números), e por Telegram se
`TELEGRAM_BOT_TOKEN` e `TELEGRAM_CHAT_ID` estiverem no `.env`. Cada tipo
pode ser ligado ou desligado: servidor fora do ar/voltou, login SSH de
IP novo, IP bloqueado no painel, login no painel, credencial exibida,
mudança de SSH pelo painel, proteção desligada no servidor (firewall,
fail2ban, SSH voltando a aceitar senha), disco acima de 90%, ações em
containers feitas pelo painel e atualizações de segurança iniciadas pelo
painel.

## O que o agente coleta

  -----------------------------------------------------------------------
  Item                                De onde
  ----------------------------------- -----------------------------------
  fail2ban: ativo, jails, IPs banidos `fail2ban-client status`

  Firewall: tipo, ativo, política,    `ufw`, `firewall-cmd`, `nft`,
  regras                              `iptables`

  Portas em escuta e processo         `ss -tulnp`

  Serviços rodando                    `systemctl list-units`

  Docker: containers, imagem, estado, `docker ps -a` e rótulos dos
  portas, projetos compose            containers

  Swarm: serviços, réplicas, imagem   `docker service ls` (só no manager)

  Kubernetes: deployments, réplicas,  `kubectl` ou `k3s kubectl`
  pods                                

  Logins SSH aceitos                  `journalctl` ou
                                      `/var/log/auth.log`,
                                      `/var/log/secure`

  Configuração do SSH                 `sshd -T`

  Atualizações pendentes, reinício    `apt-get -s upgrade` ou
  pendente                            `dnf check-update` (1x por hora)

  CPU, memória, disco, carga, uptime  `/proc`

  Logins SSH recusados (24 h, por IP) `journalctl`/`auth.log`,
  e IPs banidos agora                 `fail2ban-client`

  Redes, vizinhos na rede privada,    `ip addr`, `ip neigh`, `ip route`,
  roteadores e conexões com outros    `ss`
  servidores                          
  -----------------------------------------------------------------------

Conexões pela internet só entram no relatório quando o outro lado é um
servidor cadastrado (o painel envia a lista de IPs ao agente);
visitantes dos seus sites nunca aparecem.

**Instalar, reinstalar e remover**: o agente é instalado pelo cadastro
(opção marcada) ou depois, em **Detalhes → Conexão e credenciais →
Agente → Instalar agente / Reinstalar**; reinstalar também atualiza para
a versão do painel. Ao **excluir o servidor**, deixe marcado
"Desinstalar também o agente do servidor" para o painel remover o
serviço e os arquivos. À mão, no servidor:
`systemctl disable --now sentinela-agent && rm -rf /usr/local/bin/sentinela-agent /etc/systemd/system/sentinela-agent.service /etc/sentinela && systemctl daemon-reload`.

O agente roda como root porque `ufw status`, `fail2ban-client` e
`sshd -T` exigem. Para ver exatamente o que ele envia:
`sentinela-agent -once`.

## Nota de segurança (0 a 100)

  -----------------------------------------------------------------------
  Verificação                         Desconto
  ----------------------------------- -----------------------------------
  Sem firewall ativo                  25

  Sem fail2ban ativo                  20

  SSH aceita login por senha          15

  Porta sensível (MySQL, PostgreSQL,  15 (5 se houver firewall ativo)
  Redis, MongoDB, Docker API...)      
  escutando em todas as interfaces    

  SSH aceita root com senha           10

  Atualizações de segurança pendentes 10

  Reinício pendente                   5
  -----------------------------------------------------------------------

Os pesos estão em `internal/server/score.go`.

## Decisões de segurança

-   Senhas, chaves privadas e o segredo do 2FA: AES-256-GCM com a chave
    mestra, que fica fora do arquivo de dados. Cada valor é amarrado ao
    seu servidor.
-   Senha do painel: PBKDF2-SHA256, 600 mil iterações. 5 erros bloqueiam
    o IP por 10 minutos.
-   Primeiro acesso exige um código impresso no log, para ninguém
    configurar o painel antes de você.
-   Cada agente tem um token próprio; o painel guarda só o hash.
-   O terminal só executa comandos fixos (shell, htop, docker
    logs/stats); o nome do container é validado. O WebSocket só aceita a
    mesma origem.
-   Dados dos agentes entram na tela sempre como texto, nunca como HTML.
-   Exibir ou copiar uma credencial pede a senha do painel (a
    confirmação vale por 5 minutos) e fica no histórico.

Recomendado: restringir o painel aos seus IPs (exemplo comentado no
`Caddyfile`) ou colocá-lo atrás de uma VPN. Ele concentra o acesso a
todos os seus servidores.

## Estado do projeto

Versão 2.5 (painel) e 0.5.0 (agente), em produção. Cada mudança que mexe
em SSH ou firewall foi testada numa VM Ubuntu 26.04 real (qemu, sem
privilégios), inclusive a reversão automática quando o painel perde a
conexão no meio da mudança. A interface é testada no Chromium (sem
cabeça) a cada versão.

O painel força a Cloudflare a não reescrever a página
(`Cache-Control: no-transform`) e versiona os arquivos da interface
(`app.js?v=<hash>`), para que cada versão nova apareça sem cache antigo.

Limitações conhecidas:

-   Um único usuário administrador.
-   Dados em um arquivo JSON (`/data/sentinela.json`): suficiente para
    dezenas de servidores; para equipe ou histórico longo, migrar para
    SQLite ou PostgreSQL.
-   Guarda os últimos 5.000 eventos e só o relatório mais recente de
    cada servidor (sem gráficos históricos).
-   O agente exige systemd.
-   O passo 5 (SSH só para o painel) só funciona com ufw.
-   O mapa mostra as conexões abertas no último minuto; uma que abre de
    vez em quando pode não aparecer na hora.

## Recuperar o 2FA sem o celular

A ferramenta `cmd/sentinela-2fa` gera o código a partir da chave mestra
e do arquivo de dados:

``` sh
ssh meu-servidor 'cat /caminho/do/volume/sentinela.json' | go run ./cmd/sentinela-2fa -key ./chave-mestra
```

## Desenvolvimento

Precisa de Go 1.27+ (veja `go.mod`) e acesso à internet.

``` sh
make vendor        # baixa xterm.js e o gerador de QR do CDN e confere o hash de cada arquivo
make run           # compila painel e agentes e sobe em http://localhost:8080
go test ./...      # testes (rodam sem servidor real: os scripts são testados com saídas gravadas)
go vet ./...
```

O `Dockerfile` faz o mesmo em duas etapas e também confere os hashes dos
arquivos do CDN.

## Estrutura

    cmd/server        painel (main)
    cmd/agent         agente (main)
    cmd/sentinela-2fa recuperação do código 2FA
    internal/server   API, cofre, login/2FA, SSH, instalação do agente, terminal, alertas, nota,
                      endurecimento do SSH, pessoas com acesso, mapa da rede e desenho do mapa
    internal/agent    coletores
    internal/report   formato do relatório (compartilhado)
    internal/web      interface (HTML/CSS/JS embutidos; canvas.js é a tela principal)

Variáveis de ambiente do painel: `SENTINELA_ADDR`, `SENTINELA_DATA`,
`SENTINELA_PUBLIC_URL`, `SENTINELA_MASTER_KEY`, `SENTINELA_AGENT_DIR`,
`SENTINELA_TRUST_PROXY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`.

## Autor e apoio

Criado por **Matheus Pastorini**.

-   Dúvidas, sugestões ou parcerias: WhatsApp **(82) 98889-8565**
-   Encontrou um bug ou tem uma ideia? Abra uma *issue*; melhorias são
    bem-vindas por *pull request*.
-   Gostou do projeto? Deixe uma ⭐ no GitHub e compartilhe.
-   Quer apoiar o desenvolvimento? **Pix: 82988898565**
