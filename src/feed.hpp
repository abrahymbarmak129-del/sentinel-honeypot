#pragma once

#include <atomic>
#include <string>
#include <vector>

#include "config.hpp"

namespace hp {

// Daily CISA KEV pull. Keeps entries whose dateAdded is newer than the last run
// and posts them as feed events to the same ingest endpoint.
class ThreatFeed {
public:
    ThreatFeed(Config cfg, std::string data_dir);
    void run(std::atomic<bool>& running);
    bool run_once(std::string& err);

private:
    std::string load_last_date();
    void save_last_date(const std::string& date);
    int post_events(const std::vector<std::string>& events, std::string& err);

    Config cfg_;
    std::string data_dir_;
    std::string state_path_;
};

}  // namespace hp
