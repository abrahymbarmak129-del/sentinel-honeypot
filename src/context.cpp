#include "services.hpp"

#include "enrich.hpp"

#include <thread>

namespace hp {

bool RateLimiter::allow(const std::string& ip) {
    std::lock_guard<std::mutex> lock(mu_);
    auto now = std::chrono::steady_clock::now();

    // Drop idle entries now and then so the map cannot grow forever.
    if (now - last_sweep_ > std::chrono::minutes(5)) {
        for (auto it = entries_.begin(); it != entries_.end();) {
            if (now - it->second.last_seen > std::chrono::minutes(10) && it->second.concurrent == 0) {
                it = entries_.erase(it);
            } else {
                ++it;
            }
        }
        last_sweep_ = now;
    }

    Entry& e = entries_[ip];
    e.last_seen = now;
    while (!e.hits.empty() && now - e.hits.front() > std::chrono::minutes(1)) e.hits.pop_front();
    if (static_cast<int>(e.hits.size()) >= per_minute_) return false;
    if (e.concurrent >= max_concurrent_) return false;
    e.hits.push_back(now);
    ++e.concurrent;
    return true;
}

void RateLimiter::release(const std::string& ip) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = entries_.find(ip);
    if (it != entries_.end() && it->second.concurrent > 0) --it->second.concurrent;
}

bool Session::read_some(std::size_t want) {
    if (raw.size() >= max_bytes) {
        truncated = true;
        return false;
    }
    std::size_t room = max_bytes - raw.size();
    if (want > room) want = room;
    char buf[4096];
    if (want > sizeof(buf)) want = sizeof(buf);
    int n = tcp_recv(fd, buf, static_cast<int>(want));
    if (n <= 0) return false;
    raw.append(buf, static_cast<std::size_t>(n));
    if (raw.size() >= max_bytes) truncated = true;
    return true;
}

bool Session::send(const std::string& data) {
    return tcp_send(fd, data);
}

int Context::slow_jitter() {
    if (slow_max_ms <= slow_min_ms) return slow_min_ms;
    std::uniform_int_distribution<int> dist(slow_min_ms, slow_max_ms);
    return dist(rng);
}

void Context::maybe_slow() {
    if (!slow_mode) return;
    std::this_thread::sleep_for(std::chrono::milliseconds(slow_jitter()));
}

void Context::emit(Event& e) {
    if (e.ts.empty()) e.ts = now_iso8601();
    if (e.category.empty()) e.category = classify_event(e);
    if (e.hex.empty() && !e.text.empty()) e.hex = to_hex(e.text);
    if (geo != nullptr) geo->enrich(e);
    if (log != nullptr) log->write(e);
}

}  // namespace hp
