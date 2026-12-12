## Um servidor Paper, dois jeitos de entrar

O VoidAuth permite que contas verificadas do Minecraft Java e jogadores offline compartilhem o mesmo servidor. Quem tem conta verificada pode vincular a identidade para entrar automaticamente. Quem joga offline registra uma senha e usa `/login` quando volta.

**Sem mod no cliente e sem proxy.** Esta página cobre o plugin para Paper do [abeia-dev](https://github.com/abeia-dev/VoidAuth) — o mesmo JAR foi testado também no Purpur e no Leaf.

## Primeiros passos no Paper 26.3 ou 26.4

1. Use Java 25. Pare o servidor e faça backup do mundo e dos dados dos jogadores.
2. Coloque `VoidAuth-0.1.7.jar` na pasta `plugins/`. O PacketEvents já vem embutido.
3. Para um servidor misto sem proxy, defina `online-mode=false` no `server.properties`. Mantenha o servidor privado até confirmar a autenticação e o acesso de operador.
4. Inicie o Paper, entre e autentique como operador ou como jogador com `voidauth.admin`. O assistente de configuração abre automaticamente. Confirme sua identidade, escolha o idioma e siga as instruções. O VoidAuth recarrega as configurações ao finalizar.

**Usa Velocity?** Siga o [guia de rede](https://github.com/abeia-dev/VoidAuth#readme). Use forwarding moderno e o modo de identidade `PROXY` no backend. Forwarding legado do BungeeCord não é suportado.

## O que os jogadores veem

O login pelo chat é o padrão. A barra de XP mostra uma contagem regressiva do tempo restante para registrar ou entrar. Prefere um menu? Defina `authentication.auth-method` como `form` no `config.yml`. Fechar o menu muda para o chat naquela conexão. Clientes antigos também podem usar o chat.

| Comando | Finalidade |
| --- | --- |
| `/register` · `/login` | Criar uma conta ou entrar |
| `/premium` · `/elyby` | Vincular uma identidade verificada Mojang ou Ely.by |
| `/changepassword` | Mudar a senha |
| `/2fa` · `/recovery` | Configurar um app autenticador e recuperar o acesso |

Os códigos do autenticador servem para **recuperar a senha**, não como uma segunda pergunta em todo login. Senhas novas usam Argon2id. Tentativas repetidas de login errado acionam um cooldown progressivo.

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

---

## One Paper server, two ways to sign in

VoidAuth lets verified Minecraft Java accounts and offline players share a server. Verified players can link their accounts for automatic login. Offline players register a password and use `/login` when they return.

**No client mod or proxy required.** This page covers the Paper plugin by [abeia-dev](https://github.com/abeia-dev/VoidAuth) — the same jar was also tested on Purpur and Leaf.

## Getting started on Paper 26.3 or 26.4

1. Use Java 25. Stop the server and back up your world and player data.
2. Place `VoidAuth-0.1.7.jar` in `plugins/`. PacketEvents is included.
3. For a standalone mixed-mode server, set `online-mode=false` in `server.properties`. Keep the server private until you have verified authentication and operator access.
4. Start Paper, join and authenticate as an operator or a player with `voidauth.admin`. The setup guide opens automatically. Confirm your identity, choose the language and follow the prompts. VoidAuth reloads the settings when you finish.

**Using Velocity?** Follow the [network setup guide](https://github.com/abeia-dev/VoidAuth#readme) instead. Use modern forwarding and `PROXY` identity mode on the backend. Legacy BungeeCord forwarding is unsupported.

## What players see

Chat login is the default. The XP bar counts down the time left to register or log in. Prefer a menu? Set `authentication.auth-method` to `form` in `config.yml`. Closing the menu switches to chat for that connection. Older clients can use chat too.

| Command | Purpose |
| --- | --- |
| `/register` · `/login` | Create an account or sign in |
| `/premium` · `/elyby` | Link a verified Mojang or Ely.by identity |
| `/changepassword` | Change your password |
| `/2fa` · `/recovery` | Set up an authenticator app and recover access |

Authenticator codes are for **password recovery**, not a second prompt at every login. New passwords use Argon2id. Repeated failed attempts trigger a progressive cooldown.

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
