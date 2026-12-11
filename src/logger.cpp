#include "logger.hpp"

#include <filesystem>
#include <iostream>

namespace hp {

bool Logger::open(const std::string& dir, std::string& err) {
    std::lock_guard<std::mutex> lock(mu_);
    dir_ = dir;
    std::error_code ec;
    std::filesystem::create_directories(dir_, ec);
    if (ec) {
        err = "could not create log directory " + dir_ + ": " + ec.message();
        return false;
    }
    return open_day_locked(now_day());
}

bool Logger::open_day_locked(const std::string& day) {
    if (file_.is_open()) file_.close();
    std::string path = dir_ + "/events-" + day + ".jsonl";
    file_.open(path, std::ios::app | std::ios::binary);
    if (!file_) {
        std::cerr << "honeypot: cannot open log file " << path << "\n";
        return false;
    }
    day_ = day;
    return true;
}

void Logger::write(const Event& ev) {
    std::lock_guard<std::mutex> lock(mu_);
    std::string day = now_day();
    if (day != day_ || !file_.is_open()) {
        if (!open_day_locked(day)) return;
    }
    file_ << event_to_json(ev) << "\n";
    file_.flush();
}

}  // namespace hp
