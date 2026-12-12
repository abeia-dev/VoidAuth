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
