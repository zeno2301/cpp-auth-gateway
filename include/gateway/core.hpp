#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace gateway {

using AccountId = std::string;
using Revision = std::uint64_t;
using Permission = std::uint32_t;

struct AccountUpdate {
    AccountId id;
    // Версия монотонна для конкретной записи. Ноль зарезервирован.
    Revision revision;
    bool enabled;
    std::vector<Permission> grants;
};

enum class SyncResult { applied, stale, duplicate, conflict, invalid };

class Core {
public:
    using Clock = std::chrono::steady_clock;
    // Вызывается адаптером после проверки учётных данных. Версия должна
    // соответствовать записи, на которой проводилась проверка.
    using TokenSource = std::function<std::string()>;

    Core(TokenSource tokens, Clock::duration ttl, std::size_t capacity);
    SyncResult synchronize(AccountUpdate update);
    std::optional<std::string> issue(const AccountId& id, Revision verified_revision);
    bool revoke(const std::string& token);
    bool authorize(const std::string& token, Permission required) const;
    // Пакетная проверка всех прав: один поиск сессии, один поиск аккаунта.
    bool authorize_all(const std::string& token, const std::vector<Permission>& required) const;
    std::size_t prune_expired();

private:
    struct Account {
        Revision revision;
        bool enabled;
        std::vector<Permission> grants;
    };
    struct Session {
        AccountId id;
        Revision revision;
        Clock::time_point expires;
    };

    // Возвращённый указатель действителен только под блокировкой mutex_.
    const Account* resolve_locked(const std::string& token) const;
    bool active_locked(const Session& session, Clock::time_point now) const;

    TokenSource tokens_;
    Clock::duration ttl_;
    std::size_t capacity_;
    mutable std::shared_mutex mutex_;
    std::unordered_map<AccountId, Account> accounts_;
    std::unordered_map<std::string, Session> sessions_;
};

} // namespace gateway
