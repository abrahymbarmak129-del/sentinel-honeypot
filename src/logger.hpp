#pragma once

#include <fstream>
#include <mutex>
#include <string>

#include "common.hpp"

namespace hp {

// Appends one JSON object per line, rotating by UTC day.
class Logger {
public:
    bool open(const std::string& dir, std::string& err);
    void write(const Event& ev);
    const std::string& dir() const { return dir_; }

private:
    std::mutex mu_;
    std::string dir_;
    std::string day_;
    std::ofstream file_;

    bool open_day_locked(const std::string& day);
};

}  // namespace hp
