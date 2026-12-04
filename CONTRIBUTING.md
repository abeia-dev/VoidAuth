# Contribuindo com o VoidAuth

## Build e testes

Use um JDK 25 e o Gradle wrapper do repositório:

```bash
./gradlew build
```

No Windows, use `./gradlew.bat build`. O comando compila todos os módulos e executa os testes. Os testes do núcleo ficam em `core/src/test`; adicione ou ajuste testes ali quando a mudança afetar a lógica compartilhada.

## Estilo

O projeto usa Java nos módulos e Kotlin DSL nos arquivos do Gradle. Siga o estilo dos arquivos existentes, mantenha as mudanças pequenas e não faça reformatação em massa. Não altere line endings ou encoding sem necessidade. Todo arquivo Java dos módulos deve manter o identificador `SPDX-License-Identifier: GPL-3.0-only` em seu header.

## Licença das contribuições

As contribuições entram sob **GPL-3.0-only**, a mesma licença do projeto (inbound = outbound). Não há CLA. Ao enviar uma contribuição, você declara que tem o direito de disponibilizá-la nesses termos.

Não relicencie o projeto nem remova avisos de copyright ou atribuição. PRs que adicionem ou alterem código, dependências, licenças ou atribuições de terceiros devem atualizar `THIRD_PARTY.md` e os textos em `licenses/` na mesma mudança, além de preservar os avisos upstream aplicáveis.

## Pull requests

Descreva o problema, a mudança e como ela foi testada. Inclua o resultado do build e mantenha o escopo do PR focado. Relate vulnerabilidades privadamente conforme `SECURITY.md`, em vez de abrir uma issue pública.
