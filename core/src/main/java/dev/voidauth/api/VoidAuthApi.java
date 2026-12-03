/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.api;

import dev.voidauth.core.VoidAuthAccountStore;
import dev.voidauth.core.VoidAuthSessionStore;
import java.sql.SQLException;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/** Read-only account access. Database queries must run outside the server tick thread. */
public final class VoidAuthApi {
    public record VoidAuthAccountInfo(UUID uuid, String name, long createdAt) { }

    private final VoidAuthAccountStore accounts;
    private final VoidAuthSessionStore sessions;

    public VoidAuthApi(VoidAuthAccountStore accounts, VoidAuthSessionStore sessions) {
        this.accounts = Objects.requireNonNull(accounts);
        this.sessions = Objects.requireNonNull(sessions);
    }

    public boolean isAuthenticated(UUID uuid) {
        return sessions.isAuthenticated(Objects.requireNonNull(uuid));
    }

    public Optional<VoidAuthAccountInfo> getAccount(UUID uuid) throws SQLException {
        UUID accountUuid = sessions.accountUuid(Objects.requireNonNull(uuid)).orElse(uuid);
        return accounts.find(accountUuid).map(account ->
                new VoidAuthAccountInfo(account.uuid(), account.name(), account.createdAt()));
    }

    public java.util.List<VoidAuthAccountInfo> listAccounts(int offset, int limit) throws SQLException {
        return accounts.list(offset, limit);
    }
}
