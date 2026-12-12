## One Paper server, two ways to sign in

VoidAuth lets verified Minecraft Java accounts and offline players share a server. Verified players can link their accounts for automatic login. Offline players register a password and use `/login` when they return.

**No client mod or proxy required.** This page covers the Paper plugin by [abeia-dev](https://github.com/abeia-dev/VoidAuth).

## Getting started on Paper 26.3 or 26.4

1. Use Java 25. Stop the server and back up your world and player data.
2. Place `VoidAuth-0.1.6.jar` in `plugins/`. PacketEvents is included.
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

[Documentation in Portuguese](https://github.com/abeia-dev/VoidAuth#readme) · [Report an issue](https://github.com/abeia-dev/VoidAuth/issues) · [Source code](https://github.com/abeia-dev/VoidAuth) · GPL-3.0-only
