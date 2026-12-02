# VoidAuth

Autenticação de senha para jogadores Java, offline e verificados, no mesmo servidor, em Paper, Fabric e Velocity.

O VoidAuth existe para resolver um problema específico: servidores que aceitam conta original e conta pirata sem precisar de proxy, sem `online-mode=true` e sem montar dois servidores. Ele verifica a identidade Mojang no próprio handshake de login, então quem tem conta original entra direto e quem não tem registra uma senha.

> **Status:** projeto em desenvolvimento inicial. Ainda não há release publicada. Use em servidor de testes antes de levar para produção.

**Use versão recente de tudo: plugin, servidor e cliente. Isso não é preferência, é requisito de funcionamento e de segurança.**

O fluxo principal de autenticação é um diálogo pré-join, que só existe em clientes modernos. Cliente antigo sem suporte a diálogo cai no fluxo de chat, que funciona, mas é mais lento, mais feio e mais sujeito a erro de digitação. O plugin usa a API de Dialog e de conexão de configuração do Paper, e servidor desatualizado simplesmente não tem esses métodos, então ele não sobe. A verificação premium depende de detalhes do protocolo de login, criptografia e `hasJoined`, pacotes que o Minecraft muda com frequência, e por isso o VoidAuth é compilado contra uma versão específica e precisa ser atualizado junto. Correções de segurança saem na versão mais nova, e senha de jogador em plugin desatualizado é senha de jogador em risco. O plugin é compilado contra `paper-api 26.3`, com `api-version: 26.3`, e rodar em Paper mais antigo que isso não é suportado. Se você precisa atender cliente antigo, instale ViaVersion e ViaBackwards no proxy ou no servidor: o VoidAuth detecta a versão do cliente e escolhe sozinho entre diálogo e chat, mas a experiência continua sendo melhor no cliente atualizado.

## Recursos

- `/register`, `/login`, `/logout`, `/changepassword` e `/unregister` com aliases em português (`registrar`, `entrar`, `sair`, `mudarsenha`)
- Diálogo pré-join com botões de entrar, registrar, recuperar e usar chat
- Verificação de identidade Mojang no handshake com `online-mode=false`
- `/premium` para vincular a conta original e auto-login premium por conta
- 2FA TOTP via `/2fa` com códigos de recuperação cifrados em AES-GCM
- Hash de senha em Argon2id com política de senha configurável e lista de senhas bloqueadas
- Títulos de tela configuráveis ao logar e ao registrar
- Rate limit com cooldown progressivo, limite de conexões por IP e checagem de IP duplicado
- Sessão persistente com auto-login e política de vínculo por IP
- QR code em mapa para login
- SQLite local, H2 ou MySQL com HikariCP
- Export/import de contas em JSON e importadores de outros plugins
- 20 idiomas, incluindo pt-BR
- Filtro de log para não vazar senha no console

## Requisitos

- Java 21 ou superior em runtime
- Java 25 para compilar (o módulo `bukkit` usa `options.release = 25`, e JDK mais antigo quebra o build)
- Paper correspondente a `api-version 26.3`
- Gradle pelo wrapper do repositório

O PacketEvents já vem embutido no jar, não instale separado.

## Clonando e compilando

```bash
git clone https://github.com/abeia-dev/VoidAuth.git
cd VoidAuth
./gradlew build
```

Os jars ficam em `bukkit/build/libs/VoidAuth-<versão>.jar`, `velocity/build/libs/` e `fabric/build/libs/`.

Para gerar só o jar do Paper, com as libs embutidas e relocadas, rode `./gradlew :bukkit:shadowJar`.

## Paper

1. Pare o servidor.
2. Defina `online-mode=false` no `server.properties`.
3. Coloque o jar em `plugins/`.
4. Suba o servidor e pare de novo para gerar o `plugins/VoidAuth/config.yml`.
5. Ajuste `authentication.identity-mode` conforme a tabela de modos abaixo.
6. Suba o servidor.

Com `identity-mode: AUTO` o plugin verifica cada conexão na Mojang: conta original entra verificada e conta sem original recebe o formulário de registro.

Não ligue `online-mode=true` junto com o modo `AUTO`, porque aí todo jogador chega autenticado e o plugin vira só um gerenciador de 2FA.

## Velocity

O modo `PROXY` serve para topologia com proxy: o proxy valida o forwarding moderno e o backend roda em `online-mode=true`.

1. Configure `player-info-forwarding-mode: modern` e um `forwarding-secret` no `velocity.toml`.
2. Coloque o jar do módulo `velocity` no proxy e o do `bukkit` nos backends.
3. No backend, use `authentication.identity-mode: PROXY`.

O plugin confere o forwarding via reflexão no `GlobalConfiguration` do Paper e se recusa a subir se estiver desligado.

## Fabric

O módulo `fabric` é um mod de servidor e também de cliente, para o estado de login misto. Coloque o jar em `mods/` junto do Fabric API. O diálogo e o guard de movimento usam mixins, então não combine com outro plugin de auth no mesmo servidor.

## Configuração

O arquivo é `plugins/VoidAuth/config.yml` e vem comentado chave por chave. Recarregue com `/voidauth reload` quando a chave permitir; as marcadas como *restart* exigem reinício.

```yaml
language: pt-BR
authentication:
  identity-mode: AUTO   # ONLINE | OFFLINE_ONLY | MIXED | AUTO | PROXY
  login-timeout-seconds: 45
  rate-limit:
    maximum-failures: 3
    window-seconds: 300
    cooldown-seconds: 30
passwords:
  minimum-length: 8
  maximum-length: 128
```

| Modo | Comportamento |
|---|---|
| `ONLINE` | Só conta original, `online-mode=true` |
| `OFFLINE_ONLY` | Exige senha de todos, passando por registro e login |
| `MIXED` / `AUTO` | Conta original entra verificada; os demais registram senha |
| `PROXY` | Auth no proxy, backend com forwarding moderno |

Outras seções relevantes são `prejoin.dialogs` (`auto`, `always` ou `never`), `prejoin.chat-fallback`, `titles.*`, `sessions.ip-binding` e `bedrock.mode`.

## Banco de dados

Por padrão o VoidAuth usa SQLite em `plugins/VoidAuth/accounts.db`. Para MySQL, use:

```yaml
storage:
  mode: MYSQL
  mysql:
    host: localhost
    port: 3306
    database: voidauth
    username: voidauth
    password-env: VOIDAUTH_DB_PASSWORD
    password: ""            # alternativa sem variável de ambiente
    pool-size: 5
```

A precedência é `password-env`, se definida e resolvida, depois `password`, e erro no startup se nenhuma existir. O recomendado é variável de ambiente; se preferir a senha no `config.yml`, o plugin a resolve em memória e não grava nada em disco, mas não versione esse arquivo com a senha dentro.

Crie o banco e o usuário antes de subir: o VoidAuth cria as tabelas sozinho, mas não cria o schema do MySQL.

## Comandos

| Comando | Aliases | Permissão |
|---|---|---|
| `/register <senha> <senha>` | `reg`, `registrar` | — |
| `/login <senha>` | `log`, `entrar` | — |
| `/logout` | `sair` | — |
| `/changepassword <atual> <nova> <nova>` | `changepass`, `mudarsenha` | — |
| `/unregister <senha> <senha>` | — | `voidauth.command.unregister` |
| `/2fa <setup\|confirm\|recover>` | `recovery` | — |
| `/premium` | — | — |
| `/forcelogin <nick>` | — | `voidauth.impersonate` |
| `/voidauth <status\|reload\|debug\|admin\|verify\|delete\|dupeip\|export\|import>` | — | `voidauth.admin` |

## Permissões

Todas têm default `op`: `voidauth.admin`, `voidauth.impersonate`, `voidauth.forcelogin`, `voidauth.command.delete`, `voidauth.command.unregister`, `voidauth.command.dupeip`, `voidauth.command.register`, `voidauth.command.changepass`, `voidauth.command.export` e `voidauth.command.import`. O nó `voidauth.*` agrupa todos.

## Migração de contas

```bash
# snapshot do próprio VoidAuth
/voidauth export contas.json
/voidauth import contas.json          # dry-run
/voidauth import contas.json --apply

# de outros plugins
/voidauth import authme /caminho/authme.db
/voidauth import nlogin /caminho/users.yml
```

O import nunca sobrescreve conta existente: conflitos de UUID, nome ou identidade são detectados antes da primeira escrita, e uma falha no meio desfaz o que foi criado. Hashes legados como bcrypt, SHA-256 e SHA-512 continuam válidos e são promovidos para Argon2id no primeiro login.

Proteja o arquivo de export como protegeria o banco, porque ele carrega hash de senha e ciphertext de recuperação.

## Floodgate e Bedrock

| Modo | Comportamento |
|---|---|
| `disabled` | Floodgate detectado, jogadores Bedrock passam pelo login normal |
| `allow-unauthenticated` | Jogador Bedrock entra sem senha |
| `link-required` | Jogador Bedrock precisa de `/login` |

## Solução de problemas

**Servidor não sobe e o plugin derruba tudo:** versão de Paper abaixo do `api-version` suportado ou Floodgate em build antigo. Atualize o servidor.

**Cliente antigo não vê o formulário:** comportamento esperado, o plugin cai no chat. Instale ViaVersion e ViaBackwards e prefira clientes atualizados.

**Todo jogador já entra autenticado:** você deixou `online-mode=true` com `identity-mode: AUTO`. Volte para `false`.

**Premium não verifica:** cliente pirata não passa pela Mojang, e conta original com nome trocado recentemente pode falhar no `hasJoined`. Peça `/premium` ou login por senha.

**Senha apareceu no console:** atualize o plugin. O filtro cobre `/login` e `/register`, mas plugins de terceiros que imprimem o chat podem furar.

**Perdi a chave de recuperação:** os códigos são cifrados com a chave do servidor, e sem backup dela não há como decifrar.

## Licença

GPL-3.0-only. Veja [LICENSE](LICENSE).

O projeto embute o [PacketEvents](https://github.com/retrooper/packetevents), licenciado sob GPL-3.0-only, e por isso a obra combinada é GPL. Porções derivadas do [OpeNLogin](https://github.com/nickuc-com/OpeNLogin), sob MIT, mantêm seus avisos originais em [licenses/openlogin-MIT.txt](licenses/openlogin-MIT.txt).

## Terceiros

A lista completa de dependências, licenças e links de fonte está em [THIRD_PARTY.md](THIRD_PARTY.md).

## Comunidade da VoidBukkit: https://discord.gg/j82sapVvDf 
