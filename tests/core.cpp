#include "gateway/core.hpp"

#include <atomic>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>

// В отличие от assert, проверки выполняются и в Release-сборке.
#define CHECK(expr) do { if (!(expr)) { \
    std::cerr << __LINE__ << ": " << #expr << '\n'; return EXIT_FAILURE; \
} } while (false)

int main() {
    using namespace gateway;
    using namespace std::chrono_literals;
    unsigned sequence = 0;
    Core core([&] { return std::to_string(++sequence); }, 1h, 1);
    CHECK(!core.issue("missing", 1));
    CHECK(core.synchronize({"alice", 0, true, {}}) == SyncResult::invalid);
    CHECK(core.synchronize({"alice", 1, true, {9, 7, 9}}) == SyncResult::applied);
    CHECK(core.synchronize({"alice", 1, true, {7, 9}}) == SyncResult::duplicate);
    CHECK(core.synchronize({"alice", 1, true, {7}}) == SyncResult::conflict);
    const auto token = core.issue("alice", 1);
    CHECK(token);
    CHECK(!core.issue("alice", 1));
    CHECK(core.authorize(*token, 7));
    CHECK(!core.authorize(*token, 8));
    CHECK(core.authorize_all(*token, {9, 7}));
    CHECK(!core.authorize_all(*token, {7, 8}));
    CHECK(!core.authorize_all(*token, {}));

    CHECK(core.synchronize({"alice", 2, false, {}}) == SyncResult::applied);
    CHECK(core.synchronize({"alice", 1, true, {7}}) == SyncResult::stale);
    CHECK(!core.issue("alice", 2));
    CHECK(!core.authorize(*token, 7));
    CHECK(core.prune_expired() == 1);
    CHECK(core.synchronize({"alice", 3, true, {7}}) == SyncResult::applied);
    CHECK(!core.issue("alice", 1));
    const auto replacement = core.issue("alice", 3);
    CHECK(replacement);
    CHECK(core.revoke(*replacement));
    CHECK(!core.authorize(*replacement, 7));
    CHECK(!core.revoke(*replacement));

    // Фиксированный токен имитирует коллизию — только в тесте.
    Core collision([] { return "same"; }, 1h, 2);
    CHECK(collision.synchronize({"alice", 1, true, {7}}) == SyncResult::applied);
    CHECK(collision.synchronize({"bob", 1, true, {8}}) == SyncResult::applied);
    CHECK(collision.issue("alice", 1));
    CHECK(!collision.issue("bob", 1));
    CHECK(collision.authorize("same", 7));
    CHECK(!collision.authorize("same", 8));

    Core short_lived([] { return "short"; }, Core::Clock::duration{1}, 1);
    CHECK(short_lived.synchronize({"alice", 1, true, {7}}) == SyncResult::applied);
    const auto short_token = short_lived.issue("alice", 1);
    CHECK(short_token);
    const auto tick = Core::Clock::now();
    while (Core::Clock::now() == tick) {} // Ждём один тик монотонных часов.
    CHECK(!short_lived.authorize(*short_token, 7));
    CHECK(short_lived.prune_expired() == 1);

    // TSan полезен только если тест действительно обращается к общему Core
    // из разных потоков. Читаем старую сессию параллельно со сменой версии.
    Core concurrent([] { return "concurrent"; }, 1h, 1);
    CHECK(concurrent.synchronize({"alice", 1, true, {7}}) == SyncResult::applied);
    const auto shared = concurrent.issue("alice", 1);
    CHECK(shared);
    std::atomic<bool> reader_ready{false};
    std::atomic<bool> updated{false};
    bool granted_initially = false;
    bool granted_after_update = true;
    std::thread reader([&] {
        granted_initially = concurrent.authorize(*shared, 7);
        reader_ready.store(true, std::memory_order_release);
        do {
            concurrent.authorize_all(*shared, {7, 8});
            std::this_thread::yield();
        } while (!updated.load(std::memory_order_acquire));
        granted_after_update = concurrent.authorize(*shared, 7);
    });
    while (!reader_ready.load(std::memory_order_acquire)) std::this_thread::yield();
    const auto result = concurrent.synchronize({"alice", 2, true, {7, 8}});
    updated.store(true, std::memory_order_release);
    reader.join();
    CHECK(result == SyncResult::applied);
    CHECK(granted_initially);
    CHECK(!granted_after_update);

}
