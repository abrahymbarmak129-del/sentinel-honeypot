#pragma once

#include <atomic>
#include <string>

#include "config.hpp"

namespace hp {

// Tails the JSONL log and posts new events to the platform ingest endpoint.
// The read offset is kept in a small state file so a restart does not repost
// what was already accepted, and does not skip what was not.
class Uploader {
public:
    Uploader(Config cfg, std::string log_dir, std::string data_dir);
    void run(std::atomic<bool>& running);
    int flush_once();

private:
    std::string latest_log_file() const;
    void load_state();
    void save_state();

    Config cfg_;
    std::string log_dir_;
    std::string state_path_;
    std::string file_;
    long long offset_ = 0;
};

}  // namespace hp
