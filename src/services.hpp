#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <deque>
#include <map>
#include <mutex>
#include <random>
#include <string>

#include "common.hpp"
#include "config.hpp"
#include "logger.hpp"
#include "net.hpp"

namespace hp {

// Per source address connection budget: a sliding one minute window plus a
// cap on how many connections one address may hold at the same time.
class RateLimiter {
public:
    RateLimiter(int per_minute, int max_concurrent)
        : per_minute_(per_minute), max_concurrent_(max_concurrent) {}

    bool allow(const std::string& ip);
    void release(const std::string& ip);

private:
    struct Entry {
        std::deque<std::chrono::steady_clock::time_point> hits;
        int concurrent = 0;
        std::chrono::steady_clock::time_point last_seen;
    };

    std::mutex mu_;
    std::map<std::string, Entry> entries_;
    int per_minute_;
    int max_concurrent_;
    std::chrono::steady_clock::time_point last_sweep_ = std::chrono::steady_clock::now();
};

// One accepted connection.
struct Session {
    int fd = -1;
    std::string ip;
    int port = 0;
    std::string service;
    int timeout_ms = 30000;
    std::size_t max_bytes = 65536;
    std::string raw;
    std::size_t answered = 0;  // bytes already replied to, used by redis
    bool truncated = false;

    bool read_some(std::size_t want = 4096);
    bool send(const std::string& data);
    std::string text() const { return to_printable(raw, 1024); }
};

class Enricher;

struct Context {
    Config cfg;
    Logger* log = nullptr;
    RateLimiter* limiter = nullptr;
    Enricher* geo = nullptr;
    std::atomic<bool>* running = nullptr;
    std::string data_dir;
    bool slow_mode = false;
    int slow_min_ms = 200;
    int slow_max_ms = 1200;
    std::mt19937 rng{std::random_device{}()};

    void emit(Event& e);
    void maybe_slow();
    int slow_jitter();
};

void handle_ssh(Session& s, Context& ctx);
void handle_http(Session& s, Context& ctx);
void handle_mysql(Session& s, Context& ctx);
void handle_redis(Session& s, Context& ctx);

}  // namespace hp
