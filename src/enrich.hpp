#pragma once

#include <chrono>
#include <deque>
#include <map>
#include <mutex>
#include <string>

#include "common.hpp"

namespace hp {

// Best effort country and ASN lookup for the source address, with an in memory
// cache, a hard per lookup timeout and a lookup budget so the free API is never
// hammered. A failed lookup is cached too, so a burst of scanners costs one
// request each and no more.
class Enricher {
public:
    Enricher(bool enabled, std::string endpoint, int timeout_ms, std::string cache_file);
    ~Enricher();

    void enrich(Event& e);
    void save_cache();

private:
    struct Info {
        std::string country;
        std::string asn;
        bool ok = false;
        std::chrono::steady_clock::time_point at;
    };

    bool budget_available_locked(std::chrono::steady_clock::time_point now);

    bool enabled_;
    std::string endpoint_;
    int timeout_ms_;
    std::string cache_file_;
    std::mutex mu_;
    std::map<std::string, Info> cache_;
    std::deque<std::chrono::steady_clock::time_point> calls_;
    std::chrono::steady_clock::time_point last_save_ = std::chrono::steady_clock::now();
    bool dirty_ = false;
};

}  // namespace hp
