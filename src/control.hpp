#pragma once

#include <atomic>
#include <string>
#include <vector>

#include "config.hpp"

namespace hp {

// The dashboard: a small HTTP server that reads the capture logs and serves the
// web console in web/. It never touches the sensor's own ports and never
// executes anything it reads.
struct ControlOptions {
    std::string host = "127.0.0.1";
    int port = 8081;
    std::string web_dir;
    std::string token;      // empty means no token check (loopback only)
    std::string log_dir;
    std::string data_dir;
    std::string export_dir;
    Config cfg;
    std::vector<std::pair<std::string, int>> listeners;  // service, port
};

// Starts the dashboard on its own thread. Returns false and fills err when the
// port cannot be bound; the sensor itself keeps running in that case.
bool start_control(ControlOptions opts, std::atomic<bool>& running, std::string& err);

}  // namespace hp
