## One server, every kind of Java account

VoidAuth lets verified Minecraft Java accounts (Mojang and Ely.by) and offline players share one server. Verified players can link their identity for automatic sign-in. Offline players register a password and use `/login` when they return.

**No client mod or proxy required** for a standalone server. Downloads are available for **Paper/Purpur/Leaf**, **Spigot** (chat-only variant) and **Velocity** (proxy component), plus a server-only **Fabric** mod for Minecraft 26.4 — pick the file for your platform in the version list, or get everything on [GitHub](https://github.com/abeia-dev/VoidAuth/releases).

## What's new in 0.1.12

- **Runtime optimizations (no behavior change):** session-expiry sweep now runs every 5s instead of every second; the chat-login XP countdown only sends level/exp updates when the displayed value actually changes; HikariCP pools get explicit idle timeout (60s) and max lifetime (30min).

## What's new in 0.1.11

- **First-login anti-conflict:** the first login fixes the nickname's form (pirate, Mojang or Ely.by). After that, a different kind of account can no longer use that nickname — only the holder can free or migrate it (delete the account, or switch form with `/authmode`, or complete the proved `/premium`/`/elyby` link). This applies in every direction.
- **Login-server bypass fixed:** `/server` is blocked while the player is still logging in (not just on a bypass server), and with no reachable login server the connection is refused instead of falling through to the main server unauthenticated.

## What's new in 0.1.10

- **Optional two-step login for admins (Paper/Spigot):** set `authentication.require-admin-2fa: true` and operators / `voidauth.admin` holders must enter an authenticator code (`/2fa login <code>`) right after their password. Enrollment uses a separate Admin authenticator entry (`/2fa admin-setup` → scan the QR map → `/2fa admin-confirm <code>`) and requires a password-proved session — IP auto-login never bypasses the second factor, and an unenrolled admin is disconnected with instructions instead of entering.
- **`/authmode`:** an authenticated player can switch their own account between **pirate (offline), Mojang and Ely.by in any direction**. Switching to offline requires the current password (or sets a new one for passwordless verified accounts); switching to Mojang/Ely.by happens instantly when that identity is already proved, or after reconnecting with that provider within 10 minutes. The switch is a single transaction and disconnects the player to reconnect in the new form.

## Try it on the test server first

VoidBukkit runs a public test server so you can try VoidAuth — and the next VoidBukkit plugins — **before downloading or buying**:

```text
test.voidbukkit.vdhub.fun
```

Join with a Java client, register an account and see the whole flow live (chat login, XP-bar countdown, `/authmode`, `/2fa` and more) without installing anything.

## Getting started (Paper 26.3 or 26.4)

1. Use Java 25. Stop the server and back up your world and player data.
2. Place the latest `VoidAuth-<version>.jar` in `plugins/` (PacketEvents is bundled). For Spigot, use the `-Spigot` file instead; login is chat-only there.
3. For a standalone mixed-mode server, set `online-mode=false` in `server.properties`. Keep the server private until you have verified authentication and operator access.
4. Start the server, join and authenticate as an operator or a player with `voidauth.admin`. The setup guide opens automatically: confirm your identity, choose the language and follow the prompts. VoidAuth reloads the settings when you finish.

**Using Velocity?** Follow the [network setup guide](https://github.com/abeia-dev/VoidAuth#readme) instead. Use modern forwarding and `PROXY` identity mode on the backend. Legacy BungeeCord forwarding is unsupported.

**Using Fabric?** Install the server-only Fabric mod (Minecraft 26.4, Fabric API required) in `mods/`. Players install nothing on the client.

## What players see

Chat login is the default. The XP bar counts down the time left to register or log in. Prefer a menu? Set `authentication.auth-method` to `form` in `config.yml`. Closing the menu switches to chat for that connection. Older clients can use chat too.

| Command | Purpose |
| --- | --- |
| `/register` · `/login` | Create an account or sign in |
| `/premium` · `/elyby` | Link a verified Mojang or Ely.by identity |
| `/authmode` | Switch between pirate / Mojang / Ely.by |
| `/changepassword` · `/logout` | Change your password / end the session |
| `/2fa` · `/recovery` | Authenticator setup, password recovery — and the optional admin second factor |

Authenticator codes recover a forgotten password for any player. Separately, servers can require an authenticator code at login **for admins only** (see above) — regular players are never asked for a second factor. New passwords use Argon2id, and repeated failed attempts trigger a progressive cooldown.

## Moving from another plugin

VoidAuth reads SQLite databases from **AuthMe, nLogin, OpenLogin, LibreLogin and FastLogin**. Back up the original database and test the migration on a private copy of your server.

For example, copy `authme.db` into `plugins/VoidAuth/imports/`, then run this in the Paper console:

```text
voidauth import authme authme.db
```

Check the import summary and test a migrated account before reopening the server. Existing accounts are preserved. Unsupported hashes are skipped rather than treated as passwords.

## Configuration and support

Choose from 20 languages. Change `language` in `config.yml` and run `/voidauth reload` to translate the configuration comments while keeping your values.

[Full documentation](https://github.com/abeia-dev/VoidAuth#readme) · [Report an issue](https://github.com/abeia-dev/VoidAuth/issues) · [Source code](https://github.com/abeia-dev/VoidAuth) · GPL-3.0-only

---

## Um servidor, todos os tipos de conta Java

O VoidAuth permite que contas verificadas do Minecraft Java (Mojang e Ely.by) e jogadores offline compartilhem o mesmo servidor. Quem tem conta verificada pode vincular a identidade para entrar automaticamente. Quem joga offline registra uma senha e usa `/login` quando volta.

**Sem mod no cliente e sem proxy** num servidor standalone. Há downloads para **Paper/Purpur/Leaf**, **Spigot** (variante só por chat) e **Velocity** (componente de proxy), além do mod **Fabric** (só servidor) para Minecraft 26.4 — escolha o arquivo da sua plataforma na lista de versões, ou pegue tudo no [GitHub](https://github.com/abeia-dev/VoidAuth/releases).

## Novidades da 0.1.12

- **Otimizações de runtime (sem mudança de comportamento):** a varredura de sessões expiradas roda a cada 5s em vez de a cada segundo; a contagem regressiva de XP no chat só envia atualização quando o valor exibido muda de fato; os pools HikariCP ganham idle timeout (60s) e vida máxima (30min) explícitos.

## Novidades da 0.1.11

- **Anti-conflito de primeiro login:** o primeiro login fixa a forma do nick (pirata, Mojang ou Ely.by). Depois disso, outro tipo de conta não consegue mais usar aquele nick — só o próprio titular libera ou migra (excluir a conta, trocar com `/authmode`, ou concluir o vínculo provado de `/premium`/`/elyby`). Vale em qualquer direção.
- **Bypass do servidor de login corrigido:** o `/server` é bloqueado enquanto o jogador ainda está logando (não só num servidor de bypass) e, sem servidor de login alcançável, a conexão é recusada em vez de cair direto no servidor principal sem autenticação.

## Novidades da 0.1.10

- **Login em duas etapas opcional para admins (Paper/Spigot):** com `authentication.require-admin-2fa: true`, operadores e quem tem `voidauth.admin` precisam digitar um código do autenticador (`/2fa login <código>`) logo após a senha. O cadastro usa uma entrada Admin separada do autenticador (`/2fa admin-setup` → escaneie o mapa QR → `/2fa admin-confirm <código>`) e exige sessão provada por senha — o auto-login por IP nunca pula a segunda etapa, e admin não cadastrado é desconectado com instruções em vez de entrar.
- **`/authmode`:** o jogador autenticado troca a forma da própria conta entre **pirata (offline), Mojang e Ely.by em qualquer direção**. Virar pirata exige a senha atual (ou define uma nova, para contas verificadas sem senha); virar Mojang/Ely.by é imediato quando a identidade já está provada, ou após reconectar com aquele provedor em até 10 minutos. A troca é uma transação única e desconecta o jogador para reconectar já na nova forma.

## Teste antes no servidor de teste

A VoidBukkit mantém um servidor de teste público para você experimentar o VoidAuth — e os próximos plugins da VoidBukkit — **antes de baixar ou comprar**:

```text
test.voidbukkit.vdhub.fun
```

Entre com um cliente Java, registre uma conta e veja o fluxo completo ao vivo (login pelo chat, contagem na barra de XP, `/authmode`, `/2fa` e mais), sem instalar nada.

## Primeiros passos (Paper 26.3 ou 26.4)

1. Use Java 25. Pare o servidor e faça backup do mundo e dos dados dos jogadores.
2. Coloque o `VoidAuth-<versão>.jar` mais recente na pasta `plugins/` (o PacketEvents já vem embutido). No Spigot, use o arquivo `-Spigot`; lá o login é só pelo chat.
3. Para um servidor misto sem proxy, defina `online-mode=false` no `server.properties`. Mantenha o servidor privado até confirmar a autenticação e o acesso de operador.
4. Inicie o servidor, entre e autentique como operador ou jogador com `voidauth.admin`. O assistente de configuração abre automaticamente: confirme sua identidade, escolha o idioma e siga as instruções. O VoidAuth recarrega as configurações ao finalizar.

**Usa Velocity?** Siga o [guia de rede](https://github.com/abeia-dev/VoidAuth#readme). Use forwarding moderno e o modo de identidade `PROXY` no backend. Forwarding legado do BungeeCord não é suportado.

**Usa Fabric?** Instale o mod Fabric (só servidor, Minecraft 26.4, com Fabric API) em `mods/`. Os jogadores não instalam nada no cliente.

## O que os jogadores veem

O login pelo chat é o padrão. A barra de XP mostra uma contagem regressiva do tempo restante para registrar ou entrar. Prefere um menu? Defina `authentication.auth-method` como `form` no `config.yml`. Fechar o menu muda para o chat naquela conexão. Clientes antigos também podem usar o chat.

| Comando | Finalidade |
| --- | --- |
| `/register` · `/login` | Criar uma conta ou entrar |
| `/premium` · `/elyby` | Vincular uma identidade verificada Mojang ou Ely.by |
| `/authmode` | Trocar entre pirata / Mojang / Ely.by |
| `/changepassword` · `/logout` | Mudar a senha / encerrar a sessão |
| `/2fa` · `/recovery` | Configurar autenticador, recuperar senha — e o segundo fator opcional de admins |

Os códigos do autenticador recuperam a senha esquecida de qualquer jogador. Separadamente, o servidor pode exigir código do autenticador no login **só dos admins** (veja acima) — jogadores comuns nunca são solicitados a um segundo fator. Senhas novas usam Argon2id, e tentativas repetidas de login errado acionam um cooldown progressivo.

## Migrando de outro plugin

O VoidAuth lê bancos SQLite do **AuthMe, nLogin, OpenLogin, LibreLogin e FastLogin**. Faça backup do banco original e teste a migração numa cópia privada do servidor.

Por exemplo, copie `authme.db` para `plugins/VoidAuth/imports/` e rode no console do Paper:

```text
voidauth import authme authme.db
```

Confira o resumo da importação e teste uma conta migrada antes de reabrir o servidor. Contas existentes são preservadas. Hashes não reconhecidos são ignorados, nunca tratados como senhas.

## Configuração e suporte

São 20 idiomas disponíveis. Mude `language` no `config.yml` e rode `/voidauth reload` para traduzir os comentários da configuração mantendo os seus valores.

[Documentação completa](https://github.com/abeia-dev/VoidAuth#readme) · [Reportar um problema](https://github.com/abeia-dev/VoidAuth/issues) · [Código-fonte](https://github.com/abeia-dev/VoidAuth) · GPL-3.0-only
