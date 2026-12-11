#include "enrich.hpp"

#include <fstream>
#include <sstream>

#include "net.hpp"

namespace hp {

namespace {

std::string field_after(const std::string& body, const std::string& key) {
    std::string needle = "\"" + key + "\":";
    std::size_t pos = body.find(needle);
    if (pos == std::string::npos) return std::string();
    pos += needle.size();
    while (pos < body.size() && (body[pos] == ' ' || body[pos] == '"')) ++pos;
    std::size_t end = pos;
    while (end < body.size() && body[end] != '"' && body[end] != ',' && body[end] != '}') ++end;
    return body.substr(pos, end - pos);
}

std::string url_replace_ip(const std::string& endpoint, const std::string& ip) {
    std::string out = endpoint;
    std::size_t pos = out.find("{ip}");
    if (pos != std::string::npos) out.replace(pos, 4, ip);
    return out;
}

}  // namespace

Enricher::Enricher(bool enabled, std::string endpoint, int timeout_ms, std::string cache_file)
    : enabled_(enabled), endpoint_(std::move(endpoint)), timeout_ms_(timeout_ms), cache_file_(std::move(cache_file)) {
    if (cache_file_.empty()) return;
    std::ifstream in(cache_file_);
    if (!in) return;
    std::string line;
    while (std::getline(in, line)) {
        // ip<TAB>country<TAB>asn
        std::size_t t1 = line.find('\t');
        if (t1 == std::string::npos) continue;
        std::size_t t2 = line.find('\t', t1 + 1);
        if (t2 == std::string::npos) continue;
        Info info;
        info.country = line.substr(t1 + 1, t2 - t1 - 1);
        info.asn = line.substr(t2 + 1);
        info.ok = true;
        info.at = std::chrono::steady_clock::now();
        cache_[line.substr(0, t1)] = info;
    }
}

Enricher::~Enricher() { save_cache(); }

bool Enricher::budget_available_locked(std::chrono::steady_clock::time_point now) {
    // ip-api.com free tier allows 45 requests per minute. Stay well under it.
    while (!calls_.empty() && now - calls_.front() > std::chrono::minutes(1)) calls_.pop_front();
    if (calls_.size() >= 30) return false;
    calls_.push_back(now);
    return true;
}

void Enricher::enrich(Event& e) {
    if (!enabled_ || e.ip.empty()) return;
    auto now = std::chrono::steady_clock::now();

    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = cache_.find(e.ip);
        if (it != cache_.end()) {
            // Cache a hit for a day, a miss for ten minutes.
            auto ttl = it->second.ok ? std::chrono::hours(24) : std::chrono::minutes(10);
            if (now - it->second.at < ttl) {
                e.country = it->second.country;
                e.asn = it->second.asn;
                return;
            }
        }
        if (!budget_available_locked(now)) return;
    }

    std::string body;
    std::string err;
    Info info;
    info.at = now;
    if (http_get(url_replace_ip(endpoint_, e.ip), timeout_ms_, body, err)) {
        info.country = field_after(body, "countryCode");
        std::string asn_name = field_after(body, "as");
        if (asn_name.empty()) asn_name = field_after(body, "asname");
        info.asn = asn_name;
        info.ok = !info.country.empty() || !info.asn.empty();
    }

    {
        std::lock_guard<std::mutex> lock(mu_);
        cache_[e.ip] = info;
        dirty_ = true;
    }
    e.country = info.country;
    e.asn = info.asn;

    if (now - last_save_ > std::chrono::minutes(5)) save_cache();
}

void Enricher::save_cache() {
    std::lock_guard<std::mutex> lock(mu_);
    if (!dirty_ || cache_file_.empty()) return;
    std::ofstream out(cache_file_, std::ios::trunc);
    if (!out) return;
    for (const auto& kv : cache_) {
        if (!kv.second.ok) continue;
        out << kv.first << "\t" << kv.second.country << "\t" << kv.second.asn << "\n";
    }
    dirty_ = false;
    last_save_ = std::chrono::steady_clock::now();
}

}  // namespace hp
