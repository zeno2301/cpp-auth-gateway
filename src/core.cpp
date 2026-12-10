#include "gateway/core.hpp"

#include <algorithm>
#include <mutex>
#include <stdexcept>
#include <utility>

namespace gateway {

Core::Core(TokenSource tokens, Clock::duration ttl, std::size_t capacity)
    : tokens_(std::move(tokens)), ttl_(ttl), capacity_(capacity) {
    if (!tokens_ || ttl_ <= Clock::duration::zero() || capacity_ == 0) {
        throw std::invalid_argument("invalid session configuration");
    }
}

SyncResult Core::synchronize(AccountUpdate update) {
    if (update.id.empty() || update.revision == 0 ||
        (!update.enabled && !update.grants.empty())) {
        return SyncResult::invalid;
    }

    // Нормализуем права за пределами критической секции. Теперь порядок
    // и дубли не влияют на сравнение повторно доставленных событий.
    auto& grants = update.grants;
    std::sort(grants.begin(), grants.end());
    grants.erase(std::unique(grants.begin(), grants.end()), grants.end());

    std::unique_lock lock(mutex_);
    const auto existing = accounts_.find(update.id);
    if (existing != accounts_.end()) {
        const auto& current = existing->second;
        if (update.revision < current.revision) return SyncResult::stale;
        if (update.revision == current.revision) {
            return update.enabled == current.enabled && grants == current.grants
                ? SyncResult::duplicate : SyncResult::conflict;
        }
    }
    // Отключение хранится как запись с версией: запоздалое событие
    // с меньшей версией не должно восстановить удалённый аккаунт.
    accounts_.insert_or_assign(std::move(update.id),
        Account{update.revision, update.enabled, std::move(grants)});
    return SyncResult::applied;
}

std::optional<std::string> Core::issue(const AccountId& id, Revision verified_revision) {
    // Адаптер передаёт потокобезопасный CSPRNG. Внешний callback не должен
    // удерживать общий mutex: он может блокироваться или бросить исключение.
    auto token = tokens_();
    if (token.empty()) return std::nullopt;

    std::unique_lock lock(mutex_);
    const auto it = accounts_.find(id);
    if (it == accounts_.end() || !it->second.enabled ||
        it->second.revision != verified_revision || sessions_.size() >= capacity_) {
        return std::nullopt;
    }
    // Не перезаписываем чужую сессию даже при коллизии генератора.
    const auto now = Clock::now();
    const auto latest_start = Clock::time_point::max() - ttl_;
    const auto expiry = now > latest_start ? Clock::time_point::max() : now + ttl_;
    if (!sessions_.emplace(token, Session{id, verified_revision, expiry}).second) {
        return std::nullopt;
    }
    return token;
}

bool Core::revoke(const std::string& token) {
    std::unique_lock lock(mutex_);
    return sessions_.erase(token) != 0;
}

bool Core::active_locked(const Session& session, Clock::time_point now) const {
    if (now >= session.expires) return false;
    const auto it = accounts_.find(session.id);
    return it != accounts_.end() && it->second.enabled &&
           it->second.revision == session.revision;
}

const Core::Account* Core::resolve_locked(const std::string& token) const {
    const auto it = sessions_.find(token);
    if (it == sessions_.end() || Clock::now() >= it->second.expires) return nullptr;
    const auto account = accounts_.find(it->second.id);
    // Смена версии отзывает все старые сессии логически, без обхода кэша.
    if (account == accounts_.end() || !account->second.enabled ||
        account->second.revision != it->second.revision) return nullptr;
    return &account->second;
}

bool Core::authorize(const std::string& token, Permission required) const {
    std::shared_lock lock(mutex_);
    const auto* account = resolve_locked(token);
    return account && std::binary_search(account->grants.begin(), account->grants.end(), required);
}

bool Core::authorize_all(const std::string& token, const std::vector<Permission>& required) const {
    // Все проверки видят одну версию. Иначе обновление между отдельными
    // проверками могло бы склеить разрешения из разных снимков.
    if (required.empty()) return false;
    std::shared_lock lock(mutex_);
    const auto* account = resolve_locked(token);
    return account && std::all_of(required.begin(), required.end(), [&](Permission p) {
        return std::binary_search(account->grants.begin(), account->grants.end(), p);
    });
}

std::size_t Core::prune_expired() {
    std::unique_lock lock(mutex_);
    const auto now = Clock::now();
    const auto before = sessions_.size();
    for (auto it = sessions_.begin(); it != sessions_.end();) {
        if (!active_locked(it->second, now)) it = sessions_.erase(it);
        else ++it;
    }
    return before - sessions_.size();
}

} // namespace gateway
