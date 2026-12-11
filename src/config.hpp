#pragma once

#include <map>
#include <string>
#include <vector>

namespace hp {

// Minimal ini reader: [section] headers, key = value pairs, # and ; comments.
class Config {
public:
    bool load(const std::string& path, std::string& err);

    std::string get(const std::string& section, const std::string& key, const std::string& fallback) const;
    int get_int(const std::string& section, const std::string& key, int fallback) const;
    bool get_bool(const std::string& section, const std::string& key, bool fallback) const;
    std::vector<std::string> get_list(const std::string& section, const std::string& key,
                                      const std::string& fallback) const;

    const std::map<std::string, std::map<std::string, std::string>>& sections() const { return sections_; }

private:
    std::map<std::string, std::map<std::string, std::string>> sections_;
};

}  // namespace hp
