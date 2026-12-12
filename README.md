# Sentinela

Painel para guardar os acessos SSH dos seus servidores, validar cada acesso no cadastro,
acompanhar quem entrou e quando, e ver a situação de segurança de cada máquina.

Escrito em Go (painel e agente). O painel é um binário único com a interface embutida;
o agente é um binário estático sem dependências.

![Mapa da infraestrutura no painel](docs/mapa.png)

## Como funciona

```
 navegador ──HTTPS──> Caddy ──> painel (Go) ──SSH──> servidores
                                   ^
                                   └──HTTPS (só saída)── agente em cada servidor, a cada 60 s
```

- **Painel**: guarda as credenciais cifradas, conecta por SSH quando você pede
  (validar, instalar agente, abrir terminal/htop) e recebe os relatórios dos agentes.
- **Agente**: serviço systemd em cada servidor. Só faz conexões de saída para o painel;
  não abre porta e não recebe comandos. Se ficar 3 minutos sem enviar, o servidor é
  marcado como fora do ar e sai um alerta.

## Instalação (VPS com Docker)

```sh
cp .env.example .env
openssl rand -base64 32        # cole o resultado em SENTINELA_MASTER_KEY no .env
nano .env                      # preencha DOMAIN (precisa apontar para esta máquina)
docker compose up -d --build
docker compose logs sentinela | grep "código de configuração"
```

Abra `https://SEU_DOMINIO`, informe o código que apareceu no log e crie a senha.
Depois ative a verificação em duas etapas em **Configurações**.

Guarde uma cópia da `SENTINELA_MASTER_KEY` fora do servidor. Sem ela, as senhas e
chaves salvas não podem mais ser abertas.

## Uso

**Novo servidor** — informe IP, porta, usuário e senha ou chave privada. Ao salvar, o painel:

1. conecta e autentica (se falhar, nada é salvo e o motivo aparece na tela);
2. fixa a identidade (host key) do servidor; se ela mudar depois, a conexão é recusada;
3. instala o agente, se a opção estiver marcada (precisa de root ou sudo);
4. opcionalmente instala a chave SSH do próprio painel e deixa de guardar a sua senha.

**Tela principal: mapa da infraestrutura** — cada servidor é um nó, agrupado pela rede em que
está. As ligações entre eles aparecem com ícone, protocolo e porta:

- **linha contínua**: conexão detectada pelo agente (com tráfego animado);
- **pontilhada**: conexão cadastrada à mão;
- **tracejada**: passa pela internet, entre provedores diferentes.

Arraste os nós livremente (a posição fica salva). Roda do mouse dá zoom, arrastar o fundo
move o mapa e ⤢ encaixa tudo. A barra de cima filtra por rede, e a busca acha por nome, IP ou tag.
O olho no topo mostra ou esconde todos os IPs (ocultos por padrão).

**+ Adicionar**:

- **Servidor**: o cadastro com SSH descrito acima;
- **Serviço**: algo que o painel não acessa por SSH (banco gerenciado, Redis, Traefik,
  Cloudflare, API, GPU, Docker…), só para aparecer no mapa;
- **Rede**: com nome, tipo (borda/CDN, overlay Swarm/K8s, VPC, rede local), cor e faixa;
- **Conexão**: clique na origem e no destino e informe protocolo e porta.

Serviços, redes, conexões e posições são só desenho e documentação: nada disso altera os servidores.
Máquinas que os agentes veem na rede e não estão cadastradas aparecem com "?", e o painel lateral
delas tem o botão para cadastrar já com o IP.

**Painel lateral do servidor** (clique no nó) — status, nota de segurança, CPU/memória/disco,
firewall, fail2ban, Docker, último login SSH, último acesso pelo painel e as conexões. Botões:

- **ícones ao lado do endereço**: um copia o comando `ssh -p porta usuario@host`, o outro
  copia a senha (ou a chave privada) guardada. O da senha pede a senha do painel na
  primeira vez e vale por 5 minutos; cada cópia fica no histórico;
- **Terminal** e **htop** no navegador (usa `top` se o htop não estiver instalado);
- **Detalhes**: segurança, firewall e portas, serviços, containers (com logs ao vivo),
  histórico de acessos, tentativas bloqueadas e a aba **Conexão e credenciais** (abaixo).

**Conexão e credenciais** (em Detalhes) — teste de conexão, credenciais e:

- **Pessoas com acesso**: dá acesso SSH a outra pessoa, como o usuário do servidor ou num
  usuário próprio sem sudo. A chave pode ser gerada pelo painel (a privada é entregue uma
  única vez e não fica guardada) ou colada pela pessoa (só a pública). Remover tira só o
  acesso daquela pessoa;
- **Acesso SSH**, em passos, cada um com proteção contra ficar sem acesso (se o painel não
  conseguir entrar de novo, a mudança volta sozinha em até 2 minutos):
  1. chave exclusiva do painel para o servidor;
  2. liberar o IP do painel no firewall e no fail2ban (e remover a liberação);
  3. login só por chave, para o root ou para todos (e reativar o login por senha);
  4. trocar a porta do SSH;
  5. SSH só para o painel e IPs escolhidos (e reabrir para todos). Só com ufw.

As ações dos passos 3 a 5 pedem a senha do painel e só aparecem depois da chave do passo 1
e de um teste de conexão aprovado.

**Histórico** — logins SSH registrados em cada servidor (inclusive os feitos fora do
painel, com IP de origem), sessões abertas pelo painel com duração, alertas e exibições
de credenciais. Login vindo de um IP nunca visto naquele servidor gera alerta.

**Alertas** — sempre no histórico e no log do painel. Também por **WhatsApp**, via papi-go
(Configurações → Avisos por WhatsApp: endereço, instância, API key e números), e por Telegram
se `TELEGRAM_BOT_TOKEN` e `TELEGRAM_CHAT_ID` estiverem no `.env`. Cada tipo pode ser ligado
ou desligado: servidor fora do ar/voltou, login SSH de IP novo, IP bloqueado no painel, login
no painel, credencial exibida, mudança de SSH pelo painel, proteção desligada no servidor
(firewall, fail2ban, SSH voltando a aceitar senha) e disco acima de 90%.

## O que o agente coleta

| Item | De onde |
|---|---|
| fail2ban: ativo, jails, IPs banidos | `fail2ban-client status` |
| Firewall: tipo, ativo, política, regras | `ufw`, `firewall-cmd`, `nft`, `iptables` |
| Portas em escuta e processo | `ss -tulnp` |
| Serviços rodando | `systemctl list-units` |
| Docker: containers, imagem, estado, portas | `docker ps -a` |
| Logins SSH aceitos | `journalctl` ou `/var/log/auth.log`, `/var/log/secure` |
| Configuração do SSH | `sshd -T` |
| Atualizações pendentes, reinício pendente | `apt-get -s upgrade` ou `dnf check-update` (1x por hora) |
| CPU, memória, disco, carga, uptime | `/proc` |
| Logins SSH recusados (24 h, por IP) e IPs banidos agora | `journalctl`/`auth.log`, `fail2ban-client` |
| Redes, vizinhos na rede privada, roteadores e conexões com outros servidores | `ip addr`, `ip neigh`, `ip route`, `ss` |

Conexões pela internet só entram no relatório quando o outro lado é um servidor cadastrado
(o painel envia a lista de IPs ao agente); visitantes dos seus sites nunca aparecem.

O agente roda como root porque `ufw status`, `fail2ban-client` e `sshd -T` exigem.
Para ver exatamente o que ele envia: `sentinela-agent -once`.

## Nota de segurança (0 a 100)

| Verificação | Desconto |
|---|---|
| Sem firewall ativo | 25 |
| Sem fail2ban ativo | 20 |
| SSH aceita login por senha | 15 |
| Porta sensível (MySQL, PostgreSQL, Redis, MongoDB, Docker API…) escutando em todas as interfaces | 15 (5 se houver firewall ativo) |
| SSH aceita root com senha | 10 |
| Atualizações de segurança pendentes | 10 |
| Reinício pendente | 5 |

Os pesos estão em `internal/server/score.go`.

## Decisões de segurança

- Senhas, chaves privadas e o segredo do 2FA: AES-256-GCM com a chave mestra, que fica
  fora do arquivo de dados. Cada valor é amarrado ao seu servidor.
- Senha do painel: PBKDF2-SHA256, 600 mil iterações. 5 erros bloqueiam o IP por 10 minutos.
- Primeiro acesso exige um código impresso no log, para ninguém configurar o painel antes de você.
- Cada agente tem um token próprio; o painel guarda só o hash.
- O terminal só executa comandos fixos (shell, htop, docker logs/stats); o nome do
  container é validado. O WebSocket só aceita a mesma origem.
- Dados dos agentes entram na tela sempre como texto, nunca como HTML.
- Exibir ou copiar uma credencial pede a senha do painel (a confirmação vale por 5 minutos) e fica no histórico.

Recomendado: restringir o painel aos seus IPs (exemplo comentado no `Caddyfile`) ou
colocá-lo atrás de uma VPN. Ele concentra o acesso a todos os seus servidores.

## Estado do projeto

Versão 2.0 (painel) e 0.3.2 (agente), em produção. Cada mudança que mexe em SSH ou firewall
foi testada numa VM Ubuntu 26.04 real (qemu, sem privilégios), inclusive a reversão automática
quando o painel perde a conexão no meio da mudança. A interface é testada no Chromium
(sem cabeça) a cada versão.

O painel força a Cloudflare a não reescrever a página (`Cache-Control: no-transform`) e versiona
os arquivos da interface (`app.js?v=<hash>`), para que cada versão nova apareça sem cache antigo.

Limitações conhecidas:

- Um único usuário administrador.
- Dados em um arquivo JSON (`/data/sentinela.json`): suficiente para dezenas de
  servidores; para equipe ou histórico longo, migrar para SQLite ou PostgreSQL.
- Guarda os últimos 5.000 eventos e só o relatório mais recente de cada servidor (sem gráficos históricos).
- O agente exige systemd.
- O passo 5 (SSH só para o painel) só funciona com ufw.
- O mapa mostra as conexões abertas no último minuto; uma que abre de vez em quando pode não aparecer na hora.

## Recuperar o 2FA sem o celular

A ferramenta `cmd/sentinela-2fa` gera o código a partir da chave mestra e do arquivo de dados:

```sh
ssh meu-servidor 'cat /caminho/do/volume/sentinela.json' | go run ./cmd/sentinela-2fa -key ./chave-mestra
```

## Estrutura

```
cmd/server        painel (main)
cmd/agent         agente (main)
cmd/sentinela-2fa recuperação do código 2FA
internal/server   API, cofre, login/2FA, SSH, instalação do agente, terminal, alertas, nota,
                  endurecimento do SSH, pessoas com acesso, mapa da rede e desenho do mapa
internal/agent    coletores
internal/report   formato do relatório (compartilhado)
internal/web      interface (HTML/CSS/JS embutidos; canvas.js é a tela principal)
```

Variáveis de ambiente do painel: `SENTINELA_ADDR`, `SENTINELA_DATA`,
`SENTINELA_PUBLIC_URL`, `SENTINELA_MASTER_KEY`, `SENTINELA_AGENT_DIR`,
`SENTINELA_TRUST_PROXY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`.
