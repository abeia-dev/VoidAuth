# VoidAuth

Autenticação por senha para jogadores Java, offline e verificados, no mesmo servidor, com suporte a Paper (e forks testados como Purpur e Leaf), Spigot, Fabric e Velocity.

O VoidAuth existe para resolver um problema específico: servidores que aceitam contas originais e não originais sem precisar de proxy, sem `online-mode=true` e sem montar dois servidores. Ele verifica a identidade Mojang no próprio handshake de login, permitindo que quem tem uma conta original entre diretamente e que os demais jogadores registrem uma senha.

> **Status:** versão publicada mais recente é a **0.1.10**. Use em um servidor de testes antes de levar para produção.
>
> **Download:** [GitHub Releases](https://github.com/abeia-dev/VoidAuth/releases) · [Modrinth](https://modrinth.com/plugin/voidauthbr)
>
> **Servidor de teste:** `test.voidbukkit.vdhub.fun` — experimente o VoidAuth e os próximos plugins da VoidBukkit antes de baixar ou comprar.

**Use versões recentes de tudo: plugin, servidor e cliente. Isso não é preferência, é requisito de funcionamento e segurança.**

O padrão inicial de login é o **chat** (sem menu): quem entra digita `/register` ou `/login` no chat. O diálogo pré-join continua disponível com `authentication.auth-method: form` em clientes compatíveis; nesses clientes, fechar o menu continua pelo chat somente naquela conexão.

O plugin utiliza a API de Dialog e de conexão de configuração do Paper. Servidores desatualizados que não possuem esses métodos não são compatíveis. A verificação premium depende de detalhes do protocolo de login, criptografia e `hasJoined`, que podem mudar entre versões do Minecraft. Por isso, o VoidAuth é compilado contra uma versão específica e precisa ser atualizado junto com o servidor.

Correções de segurança são disponibilizadas nas versões mais recentes, e utilizar um plugin de autenticação desatualizado pode colocar as senhas dos jogadores em risco.

O plugin é compilado contra `paper-api 26.4` e declara `api-version: '1.21.6'`; **o mesmo JAR do Paper roda no 26.3 e no 26.4** e foi testado em runtime nessas versões e no **Purpur** e no **Leaf** 26.3 (forks do Paper). O módulo Fabric mira o Minecraft 26.4. Para **Spigot/CraftBukkit** existe uma variante própria lançada desde a 0.1.8 (login só por chat, com mundo de espera por teleporte). A compatibilidade do diálogo com clientes antigos, inclusive usando ViaVersion ou ViaBackwards, não está garantida. **Folia não é suportado** (não permite criar o mundo de espera em runtime).

## Servidor de teste

A VoidBukkit mantém um servidor de teste público para você experimentar os plugins antes de baixar ou comprar — o VoidAuth já está lá, e os próximos plugins da VoidBukkit vão entrar no mesmo lugar:

```text
test.voidbukkit.vdhub.fun
```

É só entrar com um cliente Java, registrar uma conta e ver o fluxo de login funcionando (chat por padrão, contagem na barra de XP, `/authmode`, `/2fa` etc.), sem instalar nada na sua máquina.

## Recursos

- `/register`, `/login`, `/logout` e `/changepassword`, com aliases em português (`registrar`, `entrar`, `sair`, `mudarsenha`).
- Diálogo pré-join com botões para entrar, registrar e recuperar.
- Verificação de identidade Mojang no handshake com `online-mode=false`.
- `/premium` para vincular a conta original e habilitar o auto-login premium por conta.
- `/elyby` para vincular a conta Ely.by à conta com senha (com o mesmo fluxo de confirmação do `/premium`).
- **Anti-conflito de primeiro login:** o primeiro login fixa a forma do nick (pirata, Mojang ou Ely.by). Depois disso, outro tipo de conta já não consegue usar aquele nick — só se o titular excluir a conta ou trocar de forma com `/authmode` (ou concluir o vínculo provado do `/premium`/`/elyby`). Vale nos dois sentidos e entre quaisquer tipos.
- `/authmode` para trocar a forma de autenticação da própria conta entre pirata, Mojang e Ely.by, em qualquer direção, com prova dos dois lados (sessão autenticada + identidade de destino provada ou confirmada no reconectar).
- Modo `ONLINE_ONLY`: aceita somente contas Ely.by verificadas e contas originais Mojang.
- Pré-configuração guiada automática na primeira entrada de um operador/admin (sem comando), explicando cada opção antes de perguntar.
- Prefixo das mensagens de chat personalizável (`mensagens.prefixo-fonte/cor/negrito`), com o separador elevado `»`.
- Recuperação de senha com TOTP por `/2fa` para qualquer jogador.
- Login em duas etapas **opcional** para administradores (`authentication.require-admin-2fa`, Bukkit): operadores e `voidauth.admin` cadastram um autenticador separado (`/2fa admin-setup`/`admin-confirm`) e, depois da senha, só entram após `/2fa login <código>`; admin não cadastrado é desconectado com instruções e o auto-login por IP nunca pula essa etapa.
- Hash de senha em Argon2id, com política de senha configurável e lista de senhas bloqueadas.
- Títulos de tela configuráveis ao entrar e ao registrar.
- Rate limit com cooldown progressivo, limite de conexões por IP e checagem de IP duplicado.
- Sessão persistente com auto-login e política de vínculo por IP.
- QR code em mapa para cadastrar o autenticador de recuperação — e, para admins, a entrada separada do login em duas etapas.
- SQLite local, H2 ou MySQL com HikariCP.
- Exportação e importação de contas em JSON, além de importadores de AuthMe, nLogin, OpenLogin, LibreLogin e FastLogin (Paper e Fabric).
- Contagem regressiva do tempo de login na barra de XP enquanto o jogador digita `/login` ou `/register` no chat.
- Suporte a 20 idiomas, incluindo `pt-BR`.
- Filtro de log para evitar o vazamento de senhas no console.

## Novidades e tutorial (0.1.6+)

### Minecraft 26.4

O Paper é compilado contra a API 26.4 e declara `api-version: '1.21.6'`: **o mesmo JAR roda no Paper 26.3 e no 26.4** — e também foi testado em runtime no **Purpur** e no **Leaf** 26.3. O Fabric mira o Minecraft 26.4 (Fabric API 0.169.3+). Para Spigot/CraftBukkit, use a variante `VoidAuth-<versão>-Spigot.jar` (login só por chat). Mantenha plugin, servidor e cliente atualizados. **Folia não é suportado** (não permite criar o mundo de espera em runtime).

### Correção 0.1.7: kick de "voar" ao logar

Jogadores pendentes ficam com o movimento congelado; sem permissão de voo, o servidor vanilla interpretava isso como voo ilegal e desconectava quem tentava digitar `/login` ou `/register` (atingia todo jogador offline em survival sem operador). Da 0.1.7 em diante, o plugin concede voo **somente enquanto o jogador está pendente** (o movimento continua congelado) e restaura a permissão original ao autenticar ou desconectar — nada é gravado no playerdata. Basta atualizar o JAR, sem migração de config ou de dados.

### 0.1.10: login em duas etapas para admins e `/authmode`

Duas novidades para quem administra o servidor e para quem quer mudar de forma de entrar:

- **Admin em duas etapas (opcional, Bukkit/Paper/Spigot):** com `authentication.require-admin-2fa: true`, operadores e quem tem `voidauth.admin` só concluem o login depois de informar um código do aplicativo autenticador (`/2fa login <código>`), logo após a senha. O cadastro é separado do de recuperação (`/2fa admin-setup` escaneando o mapa QR da entrada **Admin**, depois `/2fa admin-confirm <código>`) e exige uma sessão provada por senha ou conta original verificada — sessão automática por IP não basta, então use `/logout` antes de entrar com a senha. Quem ainda não cadastrou conectando como admin é desconectado com instruções; códigos errados ou repetidos são recusados, com limite de tentativas. Detalhes e passo a passo na seção [Login em duas etapas para administradores](#login-em-duas-etapas-para-administradores-bukkit) abaixo.
- **Trocar de forma com `/authmode`:** o próprio jogador troca entre pirata, Mojang e Ely.by em qualquer direção (ex.: conta Mojang que passa a entrar como pirata com senha, ou conta pirata que vira Mojang/Ely.by verificada). Virar pirata exige a senha atual (ou define uma nova, se a conta verificada era sem senha); virar Mojang/Ely.by exige a identidade provada na conexão ou um pedido de 10 minutos concluído no reconectar com aquele provedor. Veja [Trocar a forma de autenticação](#trocar-a-forma-de-autenticação-authmode).

### Primeira configuração guiada (sem comando)

Numa instalação nova, o login padrão é o **chat** (sem menu). Na primeira entrada de um **operador ou jogador com `voidauth.admin` já autenticado**, a pré-configuração abre **sozinha, sem nenhum comando digitado**, com o jogador retido no mundo de espera vazio:

1. A tela **confirma o operador/admin** na tela e explica a permissão necessária.
2. **Cada opção é explicada antes de ser perguntada** — método de login (chat ou menu+chat), modos de identidade, idioma e nome do servidor — com a marca do VoidAuth em branco e as descrições em amarelo.
3. **Botões são inconfundíveis**: aqua, negrito e sublinhados, um por linha (`▶ [ AUTO ]`). Texto explicativo nunca parece botão; `[ Cancelar ]` fica em vermelho.
4. Durante o wizard, **os mobs não miram no jogador** (nada de turbas esperando dano ser liberado).
5. Ao concluir, o plugin executa o **`/voidauth reload` no console sozinho** e só então libera o jogador para o jogo.

O progresso é salvo em `setup-state.properties`: se cair no meio, reconectar (ou reiniciar) retoma de onde parou. Valores já configurados explicitamente nunca são perguntados de novo nem sobrescritos.

### Modos de identidade

| Modo | Comportamento |
| --- | --- |
| `AUTO` (ou `MIXED`) | Contas originais entram verificadas; quem não tem conta original registra uma senha. |
| `OFFLINE_ONLY` | Todos registram e entram com senha. |
| `ONLINE` | Somente contas originais Mojang (exige `online-mode=true`). |
| `ONLINE_ONLY` | **Somente contas Ely.by verificadas e contas originais Mojang.** Nomes offline são recusados na entrada. |
| `NETWORK` (ou `PROXY`) | A verificação acontece no proxy Velocity (redes com vários servidores). |

### Anti-conflito: o primeiro login fixa o nick

O primeiro login que registra um nick (pirata, Mojang ou Ely.by) fixa a forma daquela conta. A partir daí:

- um pirata que pegou um nick primeiro **bloqueia** qualquer login daquele nick como original ou Ely.by — nenhum outro provedor entra, nem com a senha da conta pirata;
- o inverso também vale: um nick criado primeiro como original/Ely.by **bloqueia** o login pirata.
- as únicas saídas são as do próprio titular: **excluir a conta** (libera o nick para qualquer forma) ou **trocar de forma com `/authmode`** (pirata ↔ Mojang ↔ Ely.by, com prova dos dois lados). O vínculo de `/premium`/`/elyby` continua disponível para o titular autenticado concluir a migração com o reconectar provado, mas ninguém de fora consegue tomar o nick dessa forma.

No Velocity, enquanto o jogador ainda está logando, o `/server` é bloqueado e nenhuma transferência para outro servidor acontece sem a prova assinada do servidor de login — se o servidor de login cair, a conexão é recusada em vez de cair direto no servidor principal sem autenticação (falha fechada).

### Vincular conta Ely.by com `/elyby`

Espelha o `/premium`, para quem tem conta com senha e uma conta Ely.by com o **mesmo nome**:

- Se você já entrou com uma **sessão Ely.by verificada** (ex.: Legacy Launcher), `/elyby` vincula na hora e habilita o auto-login Ely.by.
- Se você está com a **conta offline (senha)**, rode `/elyby` para solicitar o vínculo e **reconecte com seu cliente Ely.by (mesmo nome) em até 10 minutos** para concluir. `/elyby cancel` cancela a solicitação.
- Logins Ely.by confirmados exibem **“Ely.by account verified and authenticated”** (com o nome do servidor na frente), em vez da mensagem genérica de conta original.
- **Nomes são únicos entre todos os tipos de conta** (offline, original e Ely.by, sem diferenciar maiúsculas/minúsculas): ninguém consegue criar uma segunda conta com um nome já usado por outro tipo. No Fabric, sessões Ely.by não são classificadas (limitação conhecida); o vínculo Ely.by funciona no Paper.

### Prefixo das mensagens no chat

Toda mensagem do plugin no chat começa com o nome do servidor (`server-name`) em **branco negrito**, numa **fonte diferente** da fonte padrão do jogo, seguido do separador elevado `»`:

```text
VoidAuth » autenticação concluída.
```

O estilo é personalizável no `config.yml` (aplica com `/voidauth reload`):

```yaml
mensagens:
  prefixo-fonte: "minecraft:uniform"   # namespace:caminho; vazio = fonte padrão do jogo
  prefixo-cor: "white"                 # nome de cor do Adventure ou "#RRGGBB"
  prefixo-negrito: true
```

### Idioma e comentários do `config.yml`

São 20 idiomas. Mudar `language:` — no YAML ou pelo wizard — **relocaliza os comentários do `config.yml` junto**: no Paper e no Velocity já no `/voidauth reload`; no Fabric, no próximo restart. Todos os valores salvos são preservados (um backup `config.yml.bak-...` é escrito antes), o arquivo continua se chamando `config.yml` e os nomes das variáveis não mudam.

### Contagem regressiva na barra de XP

Enquanto o jogador ainda precisa digitar `/login` ou `/register` no chat, a **barra de XP desce com o tempo restante**: o número do nível é exatamente a quantidade de segundos que faltam até o tempo limite de login acabar. Ao autenticar (ou sair), a experiência real do jogador é restaurada — a contagem nunca consome nem concede XP de verdade.

### Importar contas de outros plugins

Fontes aceitas: `authme`, `nlogin`, `openlogin`, `librelogin`, `fastlogin` (bancos SQLite legados) e `voidauth` (backup JSON do próprio VoidAuth).

```text
# Paper (console ou admin em jogo) — arquivos em plugins/VoidAuth/imports/
/voidauth import authme authme.db
/voidauth import nlogin nlogin.db
/voidauth export backup.json        # para exports/
/voidauth import backup.json        # backup JSON exportado

# Fabric (console) — arquivos em config/voidauth/imports/ e exports/
/voidauth import authme authme.db
/voidauth import backup.json
/voidauth export backup.json
```

No **Velocity** não há banco de contas (elas vivem no backend): digitar `/voidauth import ...` em jogo pelo proxy **encaminha ao backend atual** (Paper/Fabric) e executa lá; no console do proxy, a resposta explica isso.

Garantias da importação:

- **Nunca sobrescreve** uma conta existente: conflito de UUID, nome ou identidade mantém a conta atual intacta e as demais linhas ainda importam.
- Se algo falhar no meio, **tudo que esta importação criou é desfeito** (rollback).
- Os jogadores entram com a **mesma senha de antes**: hashes legados (bcrypt, SHA-256/SHA-512/MD5, PBKDF2, AuthMe `$SHA$`, crypt) são reconhecidos e promovidos a Argon2id no primeiro login bem-sucedido. Valor em texto puro/não reconhecido é **quarentenado** — nunca vira senha literal.
- Contas FastLogin premium são importadas sem senha, vinculadas à identidade original (auto-login premium).
- O export JSON exige hashes Argon2id: se ainda houver contas legadas não promovidas (que nunca logaram desde o import) ou sem senha (premium), o export é recusado com aviso no console — depois do primeiro login de cada conta, elas são promovidas e o export volta a funcionar.

## Servidores e versões suportados

| Servidor | Versões | JAR |
| --- | --- | --- |
| Paper | 1.21.6+ (testado em runtime na 1.21.8, 26.3 e 26.4) | `VoidAuth-<versão>.jar` |
| Purpur | 26.3 (testado em runtime) | mesmo JAR do Paper |
| Leaf | 26.3 (testado em runtime) | mesmo JAR do Paper |
| Spigot / CraftBukkit | 26.3+ (variante própria, chat-only) | `VoidAuth-<versão>-Spigot.jar` |
| Velocity | proxy (par do backend Paper) | `VoidAuthVelocity-<versão>.jar` |
| Fabric (servidor) | Minecraft 26.4 | `VoidAuthFabric-<versão>.jar` |
| Folia | **não suportado** (sem criação de mundos em runtime para o mundo de espera) | — |

Em servidores **anteriores à 1.21.6** (e no Spigot), o assistente de primeira configuração **não pergunta** o método de login (chat ou formulário): o chat é usado sempre, já que o formulário/dialog não existe nessas versões.

## Requisitos

- Java 25 para executar qualquer módulo (Paper, Velocity e Fabric) e para compilar o projeto.
- Paper, Purpur ou Leaf **1.21.6+** (o mesmo JAR do Paper; para o Fabric, Minecraft 26.4 com Fabric API 0.169.3+).
- Gradle pelo wrapper do repositório (somente para compilar).

O PacketEvents já vem embutido no JAR. Não é necessário instalá-lo separadamente.

## Compilando

Com o repositório já clonado, abra a pasta do projeto e execute:

```bash
cd VoidAuth
./gradlew build
```

Os arquivos JAR ficam em:

- `bukkit/build/libs/VoidAuth-<versão>.jar` (Paper/Purpur/Leaf)
- `bukkit/build/libs/VoidAuth-<versão>-Spigot.jar` (Spigot/CraftBukkit, login só por chat)
- `velocity/build/libs/`
- `fabric/build/libs/`

Para gerar somente o JAR do Paper, com as bibliotecas embutidas e relocadas, execute:

```bash
./gradlew :bukkit:shadowJar
```

## Paper

1. Pare o servidor.
2. Defina `online-mode=false` no `server.properties`.
3. Coloque o JAR em `plugins/`.
4. Inicie o servidor e pare-o novamente para gerar o arquivo `plugins/VoidAuth/config.yml`.
5. Ajuste `authentication.identity-mode` conforme a tabela de modos abaixo.
6. Inicie o servidor.

Com `identity-mode: AUTO`, o plugin verifica cada conexão na Mojang: uma conta original entra verificada, enquanto uma conta não original se registra pelo **chat** (padrão) ou pelo formulário/dialog, se `authentication.auth-method: form` estiver configurado e o cliente suportar.

Não utilize `online-mode=true` junto com o modo `AUTO`: essa combinação é incompatível e impede a inicialização segura.

## Velocity

O JAR do Velocity é um **componente de proxy**, não um servidor de login independente:
ele escolhe entre identidade Mojang verificada e identidade offline e, quando configurado,
restringe as transferências. O registro, as senhas e as contas continuam no VoidAuth do Paper.
Uma rede com login e lobby precisa do componente nos dois lados.

1. No `velocity.toml`, configure `online-mode = true`, `player-info-forwarding-mode = "modern"`,
   o segredo de forwarding e os servidores `[servers]` (`login` e `lobby`, por exemplo). O
   servidor inicial deve ser o de login.
2. No Paper de login, use `online-mode=false`, ative o forwarding moderno em
   `config/paper-global.yml` com o mesmo segredo de forwarding e defina
   `authentication.identity-mode: NETWORK` (ou `PROXY`) no VoidAuth. Configure a rede/firewall para que
   **somente o proxy confiável** consiga alcançar os backends. O Paper confere se o forwarding
   moderno está ativo.
3. Instale o JAR `VoidAuthVelocity-<versão>.jar` no proxy e `VoidAuth-<versão>.jar` no Paper
   de login. Inicie e pare ambos para gerar seus arquivos de configuração.
4. Gere um segundo segredo aleatório para a ponte, diferente do segredo de forwarding, por
   exemplo com `openssl rand -base64 32`. Use os mesmos valores a seguir em
   `plugins/voidauth/config.yml` no Velocity e `plugins/VoidAuth/config.yml` no Paper:

   ```yaml
   proxy:
     login-server: login     # mesmo nome registrado no velocity.toml
     ponte:
       habilitado: true
       segredo: 'COLE_AQUI_O_MESMO_SEGREDO_BASE64'
       segredo-arquivo: ''
   ```

   Alternativamente, `segredo-arquivo` aponta para um arquivo com o segredo Base64, relativo à
   pasta do plugin ou absoluto; nesse caso ele tem prioridade sobre `segredo`. Proteja o arquivo
   e os backups. As variáveis antigas `VOIDAUTH_EXPERIMENTAL_PROXY_SECRET` e
   `VOIDAUTH_EXPERIMENTAL_LOGIN_SERVER`, se definidas, têm prioridade.
5. Reinicie os dois processos e confira `/voidauth status` no console do Velocity. A ponte
   desativada **não bloqueia transferências**. Se a ponte estiver ativada com segredo inválido,
   ou a configuração não puder ser lida, o Velocity bloqueia conexões aos backends em vez de
   liberar a rede. O Paper de login também exige um segredo válido e o modo `PROXY`.

O `plugins/voidauth/config.yml` vem comentado em português. Ao atualizar a partir de um
arquivo reduzido, o VoidAuth adiciona as opções e os comentários do modelo, mantém os
valores existentes e salva um backup na pasta do plugin.

| Opção no Velocity | Efeito |
| --- | --- |
| `identity.mode` | `MIXED` aceita contas originais e nomes sem conta Mojang; `ONLINE` exige sessão Mojang válida de todo jogador. |
| `identity.max-parallel-lookups` | Limite de consultas simultâneas à Mojang em `MIXED` (1–64, padrão 8). |
| `proxy.auto-transfer-server` | Com a ponte ativa, transfere após autenticar. `AUTO` usa o servidor `lobby` se registrado; informe outro nome ou use `''` para transferência manual. |
| `proxy.ponte.retry-interval-seconds` | Intervalo entre tentativas de confirmar a sessão no Paper (1–10 s, padrão 2). |

No proxy, `/voidauth help`, `status`, `reload` e `update` são comandos administrativos.
O console pode executá-los; jogadores precisam de `voidauth.admin` **no proxy** e de uma
sessão confirmada pela ponte. A atualização também exige `voidauth.command.update`. O reload
aplica mensagens e atualização; alterações de identidade e da ponte exigem reiniciar, para não perder a
segurança das sessões ativas. O Velocity usa verificação Mojang; Ely.by no proxy não é
suportado. Subcomandos exclusivos do Paper, como `/voidauth import` e `/voidauth setup`,
digitados em jogo são encaminhados ao backend atual; os que aceitam console também podem ser
executados no console do Paper (`setup` exige jogador). O canal da ponte não substitui o
forwarding moderno nem a proteção de rede.
O filtro de logs do Velocity descarta eventos Log4j que contenham senhas de comandos
conhecidos; se não puder ser instalado, o plugin bloqueia conexões aos backends. Ele não
impede que outros plugins ou proxies observem ou registrem pacotes por seus próprios meios.

### Detecção de rede no backend

Quando o forwarding moderno do Velocity estiver habilitado no Paper, ou quando o mod
FabricProxy-Lite estiver carregado no Fabric, o VoidAuth exige
`authentication.identity-mode: NETWORK` (`PROXY` é equivalente). Se o modo não corresponder, ele interrompe a inicialização
com instruções; não altera sua configuração automaticamente. No Paper, forwarding legado
BungeeCord não é suportado: desative `settings.bungeecord` e configure o forwarding moderno.

Essa detecção depende dessas configurações/mods conhecidos. Não é possível reconhecer com
segurança todo proxy TCP ou toda rede apenas pelo endereço de conexão. Proteja os backends com
firewall e configure o modo manualmente quando necessário. A ponte de bloqueio de transferência
descrita acima atualmente é implementada apenas para o backend **Paper**; o Fabric em `NETWORK`
faz validação de identidade encaminhada, mas não confirma a sessão à ponte do Velocity.

## Fabric

O módulo `fabric` é um mod **apenas de servidor** (`environment: "server"`): os jogadores **não** precisam instalar nada no cliente. Coloque o JAR em `mods/` junto com o Fabric API. O diálogo e a proteção de movimento utilizam mixins, portanto não combine com outro plugin de autenticação no mesmo servidor. No Fabric, a classificação de sessões verificadas abrange contas Mojang; sessões Ely.by ainda não são classificadas de ponta a ponta.

## Configuração

O arquivo `plugins/VoidAuth/config.yml` contém comentários para cada chave. Recarregue com `/voidauth reload` quando a chave permitir; as marcadas como *restart* exigem reinício.

```yaml
language: pt-BR
server-name: VoidAuth   # nome do servidor nas mensagens e telas
authentication:
  identity-mode: AUTO   # ONLINE | ONLINE_ONLY | OFFLINE_ONLY | MIXED | AUTO | NETWORK (ou PROXY)
  require-admin-2fa: false   # true: operadores/voidauth.admin precisam de /2fa login após a senha (Bukkit)
  login-timeout-seconds: 45
  rate-limit:
    maximum-failures: 1
    window-seconds: 300
    cooldown-seconds: 1
passwords:
  minimum-length: 8
  maximum-length: 32
```

| Modo | Comportamento |
| --- | --- |
| `ONLINE` | Somente contas originais, com `online-mode=true`. |
| `ONLINE_ONLY` | Somente contas Ely.by verificadas e contas originais Mojang; nomes offline recusados. |
| `OFFLINE_ONLY` | Exige senha de todos os jogadores, passando pelo registro e login. |
| `MIXED` / `AUTO` | Contas originais entram verificadas; as demais registram uma senha. |
| `NETWORK` / `PROXY` | Identidade verificada pelo proxy, com forwarding moderno no backend. |

Outras seções relevantes incluem `titles.*`, `elyby` e `anti-abuso`.

## Atualização automática

O plugin checa a release mais recente no GitHub a cada inicialização e, se houver novidade, avisa no console:

`	ext
[VoidAuth] Latest version is <versão-nova> (you are on <versão-atual>): https://github.com/abeia-dev/VoidAuth/releases/tag/v<versão-nova>
`

Só é baixado automaticamente depois que o dono autoriza:

`	ext
/voidauth update              # status + checagem imediata
/voidauth update download     # baixa e valida o SHA-256 do arquivo publicado
/voidauth update authorize    # autoriza atualizações automáticas
/voidauth update revoke       # remove a autorização
/voidauth update apply        # prepara o jar para o próximo reinício
`

`yaml
atualizacao:
  habilitado: true        # false desliga qualquer checagem
  modo: AVISAR            # AVISAR (só aviso), BAIXAR (exige "update authorize") ou ATUALIZAR (sem autorização; no Paper reinicia sozinho — só para painéis como Pterodactyl)
  intervalo-minutos: 360
`

Nada é reiniciado sozinho (exceto no modo `ATUALIZAR` no Paper, que reinicia o servidor após preparar o jar — recomendado apenas para painéis estilo Pterodactyl que religam o servidor automaticamente; de um terminal comum o servidor fica offline até ser ligado de novo) e o jar em uso nunca é sobrescrito: a troca acontece apenas no próximo reinício do servidor. No Fabric o jar novo é salvo em `mods/` com o mesmo cuidado. Falhas de rede ou rate limit do GitHub são ignoradas com aviso — a checagem nunca afeta o login.

### Automação de novas versões (mantenedor)

Duas camadas automáticas mantêm o ciclo curto quando a Mojang lança uma versão nova:

1. **No servidor (já incluído):** o atualizador acima baixa a nova release do VoidAuth assim que ela existe — com `atualizacao.modo: ATUALIZAR` + autorização, ele baixa, valida o SHA-256 e reinicia sozinho (recomendado só em painéis que religam o servidor).
2. **No GitHub (`.github/workflows/`):** o `version-watch` roda todo dia, compara a versão mais nova do Minecraft/Paper com o alvo atual (`TARGET_MC`) e abre uma issue única quando sai versão nova. Ao colocar uma tag `v*` após testar, o `auto-release` compila e testa **todos** os módulos (Paper, Spigot, Velocity, Fabric) e só publica a release com os JARs e checksums se estiver tudo verde. Nada é publicado sem passar nos testes — quebrar a API nova exige ajuste humano antes da tag.
## Banco de dados

Por padrão, o VoidAuth utiliza SQLite em `plugins/VoidAuth/accounts.db`. Para utilizar MySQL, configure:

```yaml
storage:
  mode: MYSQL
  mysql:
    host: localhost
    port: 3306
    database: voidauth
    username: voidauth
    password-env: VOIDAUTH_DB_PASSWORD
    password: ""            # Alternativa sem variável de ambiente
    pool-size: 5
```

A ordem de precedência é `password-env`, se definida e resolvida, seguida de `password`. Se nenhuma delas estiver disponível, ocorre um erro na inicialização.

Recomenda-se utilizar uma variável de ambiente. Caso prefira informar a senha no `config.yml`, o plugin a resolve em memória e não grava informações adicionais em disco. Não versione esse arquivo com a senha dentro.

Crie o banco e o usuário antes de iniciar o servidor: o VoidAuth cria as tabelas automaticamente, mas não cria o schema do MySQL.

## Comandos

| Comando | Aliases | Permissão |
| --- | --- | --- |
| `/register <senha> <senha>` | `reg`, `registrar` | — |
| `/login <senha>` | `log`, `entrar` | — |
| `/logout` | `sair` | — |
| `/changepassword <atual> <nova> <nova>` | `changepass`, `mudarsenha` | — |
| `/2fa <setup\|confirm\|cancel [player]\|admin-setup\|admin-confirm <code>\|login <code>\|recover>` | `recovery` | — |
| `/premium` | — | — |
| `/elyby [cancel]` | — | — |
| `/authmode [pirata <senha>\|pirata <nova> <confirmacao>\|mojang\|elyby]` | `authform` | `voidauth.use.authmode` |
| `/forcelogin [pirata\|original\|bedrock] <nick>` | — | `voidauth.impersonate` |
| `/voidauth <status\|reload\|debug\|admin\|verify\|forcelogin\|delete\|dupeip\|export\|import\|setup [cancel\|choose <valor>]>` | — | `voidauth.admin` |
| `/voidauth update [download\|authorize\|revoke\|apply]` | - | `voidauth.command.update` |

### Trocar a forma de autenticação (`/authmode`)

O jogador autenticado pode trocar a forma da própria conta entre pirata, Mojang e Ely.by, em qualquer direção. `/authmode` sem argumentos mostra a forma atual. Virar pirata usa `/authmode pirata <senha-atual>` quando a conta já tem senha, ou `/authmode pirata <nova-senha> <confirmação>` quando a conta verificada não tem senha; a troca remove os vínculos Mojang/Ely.by e o login automático. Virar Mojang ou Ely.by usa `/authmode mojang` ou `/authmode elyby`: se a conexão atual já estiver provada naquele provedor, a troca é imediata; senão, o servidor registra um pedido válido por 10 minutos e o jogador reconecta com o cliente/launcher daquele provedor — a troca só se completa quando esse login é provado, nunca pela simples consulta do nome. Nos dois casos o jogador é desconectado para reconectar já na nova forma. Por segurança, a troca exige estar autenticado, virar pirata exige a senha atual, uma identidade já vinculada a outra conta é rejeitada sem alterar nada, e o comando fica bloqueado durante a impersonação administrativa.

### Login em duas etapas para administradores (Bukkit)

Opção **desligada por padrão**, só no Bukkit (Paper/Spigot/Purpur/Leaf). Para ligar, cadastre o autenticador **antes** de ativar:

```yaml
authentication:
  require-admin-2fa: true
```

Quem é exigido: operadores e jogadores com `voidauth.admin`. O cadastro é uma entrada **separada** da de recuperação (não usa o mesmo segredo, e código de uma não vale na outra):

1. **Entre com a senha de verdade.** Sessão automática por IP **não** é aceita para cadastrar: se você entrou automaticamente, rode `/logout` (revoga a confiança do IP e desconecta), reconecte e entre com `/login <senha>` — ou entre com uma conta original/Ely.by verificada.
2. Com a **mão principal vazia**, rode `/2fa admin-setup`. Um mapa QR privado vai para a sua mão: escaneie a entrada **Admin** no seu aplicativo autenticador (o segredo/URI **não** são impressos no chat nesse fluxo).
3. Confirme com `/2fa admin-confirm <código>`. Pronto: a partir daí, com a opção ligada, o login do admin pede as duas etapas.
4. Ative `require-admin-2fa: true` e recarregue (`/voidauth reload` no Paper/Spigot) ou reinicie. Admins online são desconectados para reconectar já no novo fluxo.

Depois de ativado, todo login de admin funciona assim: `/register` ou `/login` normalmente; em seguida o jogador fica **retido** até digitar `/2fa login <código>` da entrada Admin. Código errado, repetido ou excesso de tentativas é recusado com o mesmo aviso genérico. O auto-login automático por IP **nunca** pula essa etapa — sem o código, não há liberação; e admin **não cadastrado** é desconectado no join com a instrução de falar com o dono do servidor para organizar o cadastro (ou seja: cadastre todo admin antes de ligar a opção, senão ele não consegue entrar para cadastrar). A exigência também vale para os caminhos administrativos: `/forcelogin` e impersonação não liberam um admin dispensado do segundo fator. No Fabric, essa opção ainda não existe.

### Recuperação de senha com autenticador

Use `/2fa setup`, `/2fa confirm <código>` e `/2fa cancel` para configurar o autenticador. Depois de confirmar um autenticador, uma sessão elegível **ainda não autenticada que já esteja no jogo** pode usar `/recovery <código> <nova-senha> <confirmação>`. O VoidAuth intercepta esse comando antes do processamento normal; não envie o código ou as senhas em uma mensagem comum. Plugins ou proxies de terceiros podem observar os pacotes ou comandos, então só use componentes confiáveis. Após a troca, é necessário entrar com `/login` e a nova senha. Há limite de tentativas e um código já utilizado não pode ser repetido.

Se o jogador estiver retido no formulário pré-join, ele ainda não pode enviar esse comando em jogo; utilize o botão de recuperação do próprio formulário. O botão **Fechar menu** fecha o formulário e permite continuar pelo chat (`/login`, `/register`) **somente naquela conexão** — ao reconectar, o formulário volta se o modo configurado for `form`. Fechar o formulário nunca autentica o jogador nem levanta restrições. O autenticador deve continuar acessível: esse recurso **não** recupera um autenticador perdido.

No Paper sem um servidor de login dedicado, `authentication.waiting-world: true` (opcional) seleciona um mundo
de espera vazio — sem nenhum bloco, o jogador fica parado no ar — ainda na configuração da conexão. Assim, quem fechar o formulário vê o mundo de espera
em vez dos blocos e coordenadas da base. Após autenticar, o jogador volta à posição de jogo salva. Enquanto pendente, o plugin concede voo temporário (restaurado ao autenticar/sair) para o servidor não desconectar o jogador com o kick vanilla de "voar".
A ponte ativa em um Paper de login dedicado continua usando o servidor de login até o Velocity
confirmar a sessão.

`authentication.invulnerability-seconds` controla a imunidade a dano depois da autenticação no
Paper e Fabric. O padrão é 3 segundos; use `0` para desativar. Para contas offline voltarem sem
digitar a senha por até 24 horas no mesmo IP, mantenha `sessoes.piratas` e
`authentication.auto-login-offline` habilitados. Trocas de senha invalidam a confiança existente.

Para novos cadastros, o nome do emissor do QR usa `server-name`. No Paper, recarregue a configuração após alterá-lo; no Fabric, reinicie. Autenticadores já cadastrados não são renomeados automaticamente. O formato Key URI proíbe `:` dentro do emissor e da conta (o separador do rótulo pode ser `:` ou `%3A`, e um autenticador pode decodificar `%3A` de volta como separador); portanto `:` é substituído deterministicamente por `-`, com aviso no console, preservando um nome reconhecível nas duas partes do rótulo, que permanecem idênticas. Nomes longos demais são encurtados em um limite de caractere seguro, com reticências (`…`) marcando o corte, para caber no mapa de 128×128 — as duas partes do rótulo continuam idênticas. Apenas nomes que não podem ser exibidos com segurança em um autenticador (vazios, com caracteres de controle ou invisíveis) usam `VoidAuth` como emissor, e nesse caso um aviso é registrado no console do servidor.

## Permissões

Não existe concessão automática de OP ou de `voidauth.admin`. Para autorizar um administrador,
confirme primeiro sua identidade e autenticação, restrinja o acesso inicial ao servidor e conceda
`voidauth.admin` por um plugin de permissões confiável; como alternativa, o console pode conceder
OP com `op <nick>`. Em servidor offline, nunca confie apenas no apelido como prova de identidade.
O assistente de primeira configuração abre **automaticamente** para o primeiro operador/`voidauth.admin` autenticado numa instalação nova — **sem comando algum** — e guia por botões clicáveis no chat (texto livre só para o nome do servidor), explicando cada opção antes de perguntar e executando o reload final no console sozinho. Ele pergunta somente os valores que faltam (nome do servidor, idioma, modo de identidade, chat/menu+chat em `authentication.auth-method`), nunca sobrescreve valores já configurados explicitamente, persiste o progresso em `setup-state.properties` (retomando após reiniciar) e nunca concede OP ou permissões. Em modo offline, um apelido não verificado nunca é confiado: é preciso sessão autenticada ou conta verificada. Clientes anteriores a 1.21.6, que não abrem o formulário, usam o chat automaticamente naquela conexão.

Os nós de uso dos jogadores (`voidauth.use.login`, `voidauth.use.register`, `voidauth.use.changepassword`, `voidauth.use.2fa`, `voidauth.use.logout` e `voidauth.use.authmode`) possuem `default: true`. As permissões administrativas abaixo possuem `default: op`:

- `voidauth.admin`
- `voidauth.impersonate`
- `voidauth.forcelogin`
- `voidauth.command.delete`
- `voidauth.command.unregister`
- `voidauth.command.dupeip`
- `voidauth.command.register`
- `voidauth.command.changepass`
- `voidauth.command.export`
- `voidauth.command.import`
- `voidauth.command.update`

O nó `voidauth.*` agrupa todas as permissões.

## Migração de contas (tutorial rápido)

**1.** Pegue o arquivo de contas do plugin antigo (normalmente é um `.db` na pasta dele).
Exemplo: `plugins/AuthMe/authme.db`

**2.** Cole esse arquivo dentro da pasta `plugins/VoidAuth/imports/` do seu servidor. (Se a pasta não existir, crie.)

**3.** No console ou no jogo, rode (sendo admin/op):

```text
/voidauth import authme authme.db
```

**4.** Pronto. Vai aparecer:

```text
VoidAuth » importadas 120 conta(s) de authme, 0 linha(s) ignorada(s), 0 conta(s) existente(s) mantida(s).
```

Os jogadores entram com a **mesma senha de antes**.

Só troque o nome da fonte se seu plugin antigo for outro: `voidauth`, `nlogin`, `openlogin`, `librelogin`, `fastlogin`, `authme`.

Deu erro? Copie a mensagem do console e confira: o arquivo precisa estar dentro de `plugins/VoidAuth/imports/` e o nome da fonte precisa ser uma das seis listadas acima.

---

A importação nunca sobrescreve contas existentes: conflitos de UUID, nome ou identidade são detectados antes da primeira escrita, e uma falha durante o processo desfaz o que foi criado. Hashes legados, como bcrypt, SHA-256, PBKDF2 e crypt(3), continuam válidos e são promovidos para Argon2id no primeiro login.

Proteja o arquivo de exportação da mesma forma que protegeria o banco de dados, pois ele contém hashes de senhas e ciphertext de recuperação.

## Floodgate e Bedrock

O módulo Paper encerra o servidor ao detectar o Floodgate, para proteger as contas. A autenticação de jogadores Bedrock ainda não está disponível ou validada.

## Solução de problemas

**O servidor não inicia:** a versão do Paper pode estar abaixo da `api-version` suportada, ou o Floodgate pode estar em um build antigo. Atualize o servidor.

**Cliente antigo não exibe o formulário:** ele usa o chat automaticamente naquela conexão. Para dispensar o formulário para todos, use o padrão `authentication.auth-method: chat`.

**O plugin não inicia com `online-mode=true`:** `AUTO` exige `online-mode=false`; para o modo online, selecione `identity-mode: ONLINE` e reinicie.

**Conta premium não é verificada:** clientes não originais não passam pela verificação da Mojang, e uma conta original com nome alterado recentemente pode falhar no `hasJoined`. Solicite o uso de `/premium` ou o login por senha.

**Senha apareceu no console:** atualize o plugin. O filtro cobre `/login` e `/register`, mas plugins de terceiros que registram o chat podem contorná-lo.

**Perdi a chave de recuperação:** os códigos são cifrados com a chave do servidor. Sem um backup dessa chave, não é possível decifrá-los.

**Admin desconectado com “autenticador administrativo não cadastrado”:** com `authentication.require-admin-2fa: true`, um operador/`voidauth.admin` sem o cadastro Admin não entra — por desenho. Desligue a opção temporariamente, cadastre com `/2fa admin-setup` + `/2fa admin-confirm <código>` (após `/logout` + login por senha, se a sessão atual foi automática por IP) e ligue de novo.

**Admin preso após a senha (“conclua o login com /2fa login”):** falta a segunda etapa — digite `/2fa login <código>` com um código novo da entrada **Admin** do aplicativo (código repetido ou errado é recusado; aguarde o próximo código de 30 segundos).

**Cadastro do 2FA de admin recusado (“exige entrar com senha ou conta original verificada”):** a sessão atual entrou por auto-login de IP. Rode `/logout`, reconecte e entre com `/login <senha>` antes de `/2fa admin-setup`.

## Licença

GPL-3.0-only. Veja `LICENSE`.

O projeto embute o PacketEvents, licenciado sob GPL-3.0-only, e, por isso, a obra combinada é GPL. Porções derivadas do OpeNLogin, sob MIT, mantêm seus avisos originais em `licenses/openlogin-MIT.txt`.

## Terceiros

A lista completa de dependências, licenças e links para os códigos-fonte está em `THIRD_PARTY.md`.

## Comunidade da VoidBukkit

Entre no [Discord oficial da comunidade VoidBukkit](https://discord.gg/j82sapVvDf).


