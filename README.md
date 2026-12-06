# VoidAuth

Autenticação por senha para jogadores Java, offline e verificados, no mesmo servidor, com suporte a Paper, Fabric e Velocity.

O VoidAuth existe para resolver um problema específico: servidores que aceitam contas originais e não originais sem precisar de proxy, sem `online-mode=true` e sem montar dois servidores. Ele verifica a identidade Mojang no próprio handshake de login, permitindo que quem tem uma conta original entre diretamente e que os demais jogadores registrem uma senha.

> **Status:** projeto em desenvolvimento inicial. Ainda não há release publicada. Use em um servidor de testes antes de levar para produção.

**Use versões recentes de tudo: plugin, servidor e cliente. Isso não é preferência, é requisito de funcionamento e segurança.**

O fluxo principal de autenticação é um diálogo pré-join, disponível apenas em clientes modernos. Clientes antigos sem suporte a diálogos utilizam o fluxo de chat, que funciona, mas é mais lento, menos intuitivo e mais sujeito a erros de digitação.

O plugin utiliza a API de Dialog e de conexão de configuração do Paper. Servidores desatualizados que não possuem esses métodos não são compatíveis. A verificação premium depende de detalhes do protocolo de login, criptografia e `hasJoined`, que podem mudar entre versões do Minecraft. Por isso, o VoidAuth é compilado contra uma versão específica e precisa ser atualizado junto com o servidor.

Correções de segurança são disponibilizadas nas versões mais recentes, e utilizar um plugin de autenticação desatualizado pode colocar as senhas dos jogadores em risco.

O plugin é compilado contra `paper-api 26.3`, com `api-version: 26.3`. Executá-lo em versões anteriores do Paper não é suportado. Se você precisa atender clientes antigos, instale ViaVersion e ViaBackwards no proxy ou no servidor. O VoidAuth detecta a versão do cliente e escolhe automaticamente entre diálogo e chat, mas a experiência continua sendo melhor em clientes atualizados.

### Readme feito por IA.

## Recursos

- `/register`, `/login`, `/logout`, `/changepassword` e `/unregister`, com aliases em português (`registrar`, `entrar`, `sair`, `mudarsenha`).
- Diálogo pré-join com botões para entrar, registrar, recuperar e usar o chat.
- Verificação de identidade Mojang no handshake com `online-mode=false`.
- `/premium` para vincular a conta original e habilitar o auto-login premium por conta.
- Autenticação de dois fatores (2FA) via TOTP com `/2fa` e códigos de recuperação cifrados em AES-GCM.
- Hash de senha em Argon2id, com política de senha configurável e lista de senhas bloqueadas.
- Títulos de tela configuráveis ao entrar e ao registrar.
- Rate limit com cooldown progressivo, limite de conexões por IP e checagem de IP duplicado.
- Sessão persistente com auto-login e política de vínculo por IP.
- QR code em mapa para login.
- SQLite local, H2 ou MySQL com HikariCP.
- Exportação e importação de contas em JSON, além de importadores de outros plugins.
- Suporte a 20 idiomas, incluindo `pt-BR`.
- Filtro de log para evitar o vazamento de senhas no console.

## Requisitos

- Java 21 ou superior em runtime.
- Java 25 para compilar (o módulo `bukkit` usa `options.release = 25`, e um JDK mais antigo não é compatível com o build).
- Paper correspondente a `api-version: 26.3`.
- Gradle pelo wrapper do repositório.

O PacketEvents já vem embutido no JAR. Não é necessário instalá-lo separadamente.

## Compilando

Com o repositório já clonado, abra a pasta do projeto e execute:

```bash
cd VoidAuth
./gradlew build
```

Os arquivos JAR ficam em:

- `bukkit/build/libs/VoidAuth-<versão>.jar`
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

Com `identity-mode: AUTO`, o plugin verifica cada conexão na Mojang: uma conta original entra verificada, enquanto uma conta não original recebe o formulário de registro.

Não utilize `online-mode=true` junto com o modo `AUTO`, pois, nesse caso, todos os jogadores chegam autenticados e o plugin atua apenas como gerenciador de 2FA.

## Velocity

O modo `PROXY` serve para topologias com proxy: o proxy valida o forwarding moderno e o backend roda em `online-mode=true`.

1. Configure `player-info-forwarding-mode: modern` e um `forwarding-secret` no `velocity.toml`.
2. Coloque o JAR do módulo `velocity` no proxy e o do módulo `bukkit` nos backends.
3. No backend, utilize `authentication.identity-mode: PROXY`.

O plugin confere o forwarding via reflexão no `GlobalConfiguration` do Paper e se recusa a iniciar se ele estiver desativado.

## Fabric

O módulo `fabric` é um mod de servidor e também de cliente, para o estado de login misto. Coloque o JAR em `mods/` junto com o Fabric API. O diálogo e a proteção de movimento utilizam mixins, portanto não combine com outro plugin de autenticação no mesmo servidor.

## Configuração

O arquivo `plugins/VoidAuth/config.yml` contém comentários para cada chave. Recarregue com `/voidauth reload` quando a chave permitir; as marcadas como *restart* exigem reinício.

```yaml
language: pt-BR
server-name: VoidAuth   # nome do servidor nas mensagens e telas
authentication:
  identity-mode: AUTO   # ONLINE | OFFLINE_ONLY | MIXED | AUTO | PROXY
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
| `OFFLINE_ONLY` | Exige senha de todos os jogadores, passando pelo registro e login. |
| `MIXED` / `AUTO` | Contas originais entram verificadas; as demais registram uma senha. |
| `PROXY` | Autenticação no proxy, com forwarding moderno no backend. |

Outras seções relevantes são `prejoin.dialogs` (`auto`, `always` ou `never`), `prejoin.chat-fallback`, `titles.*`, `sessions.ip-binding` e `bedrock.mode`.

## Atualização automática

O plugin checa a release mais recente no GitHub a cada inicialização e, se houver novidade, avisa no console:

`	ext
[VoidAuth] Update available: 0.1.2 - https://github.com/abeia-dev/VoidAuth/releases/tag/v0.1.2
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
| `/unregister <senha> <senha>` | — | `voidauth.command.unregister` |
| `/2fa <setup\|confirm\|cancel [player]\|recover>` | `recovery` | — |
| `/premium` | — | — |
| `/forcelogin [pirata\|original\|bedrock] <nick>` | — | `voidauth.impersonate` |
| `/voidauth <status\|reload\|debug\|admin\|verify\|forcelogin\|delete\|dupeip\|export\|import>` | — | `voidauth.admin` |
| `/voidauth update [download\|authorize\|revoke\|apply]` | - | `voidauth.command.update` |

## Permissões

Todas as permissões abaixo possuem `default: op`:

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
VoidAuth: imported 120 account(s) from authme (0 row(s) skipped).
```

Os jogadores entram com a **mesma senha de antes**.

Só troque o nome da fonte se seu plugin antigo for outro: `voidauth`, `nlogin`, `openlogin`, `librelogin`, `fastlogin`, `authme`.

Deu erro? Copie a mensagem do console e confira: o arquivo precisa estar dentro de `plugins/VoidAuth/imports/` e o nome da fonte precisa ser uma das seis listadas acima.

---

A importação nunca sobrescreve contas existentes: conflitos de UUID, nome ou identidade são detectados antes da primeira escrita, e uma falha durante o processo desfaz o que foi criado. Hashes legados, como bcrypt, SHA-256, PBKDF2 e crypt(3), continuam válidos e são promovidos para Argon2id no primeiro login.

Proteja o arquivo de exportação da mesma forma que protegeria o banco de dados, pois ele contém hashes de senhas e ciphertext de recuperação.

## Floodgate e Bedrock

| Modo | Comportamento |
| --- | --- |
| `disabled` | Floodgate detectado; jogadores Bedrock passam pelo login normal. |
| `allow-unauthenticated` | Jogadores Bedrock entram sem senha. |
| `link-required` | Jogadores Bedrock precisam utilizar `/login`. |

## Solução de problemas

**O servidor não inicia:** a versão do Paper pode estar abaixo da `api-version` suportada, ou o Floodgate pode estar em um build antigo. Atualize o servidor.

**Cliente antigo não exibe o formulário:** comportamento esperado; o plugin utiliza o chat. Instale ViaVersion e ViaBackwards e prefira clientes atualizados.

**Todos os jogadores já entram autenticados:** verifique se `online-mode=true` está combinado com `identity-mode: AUTO`. Nesse modo, altere `online-mode` para `false`.

**Conta premium não é verificada:** clientes não originais não passam pela verificação da Mojang, e uma conta original com nome alterado recentemente pode falhar no `hasJoined`. Solicite o uso de `/premium` ou o login por senha.

**Senha apareceu no console:** atualize o plugin. O filtro cobre `/login` e `/register`, mas plugins de terceiros que registram o chat podem contorná-lo.

**Perdi a chave de recuperação:** os códigos são cifrados com a chave do servidor. Sem um backup dessa chave, não é possível decifrá-los.

## Licença

GPL-3.0-only. Veja `LICENSE`.

O projeto embute o PacketEvents, licenciado sob GPL-3.0-only, e, por isso, a obra combinada é GPL. Porções derivadas do OpeNLogin, sob MIT, mantêm seus avisos originais em `licenses/openlogin-MIT.txt`.

## Terceiros

A lista completa de dependências, licenças e links para os códigos-fonte está em `THIRD_PARTY.md`.

## Comunidade da VoidBukkit

Entre no [Discord oficial da comunidade VoidBukkit](https://discord.gg/j82sapVvDf).


