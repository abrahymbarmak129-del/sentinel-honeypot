#pragma once

#include <string>

namespace hp {

// Writes a dated CSV of everything captured, one row per event, with the
// columns an analyst needs to retrain a classifier.
class Exporter {
public:
    static bool export_day(const std::string& log_dir, const std::string& out_dir, const std::string& day,
                           int& rows, std::string& err);
    static bool export_all(const std::string& log_dir, const std::string& out_dir, int& files, int& rows,
                           std::string& err);
};

}  // namespace hp
