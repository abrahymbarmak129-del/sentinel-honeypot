#include "services.hpp"

#include <algorithm>
#include <cstdio>

namespace hp {

namespace {

struct Decoy {
    const char* path;
    int status;
    const char* content_type;
    const char* body;
};

const Decoy kDecoys[] = {
    {"/.env", 200, "text/plain",
     "APP_NAME=production-app\nAPP_ENV=production\nAPP_KEY=base64:ZmFrZS1rZXktZm9yLWRlY295LW9ubHk=\n"
     "APP_DEBUG=false\nDB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_DATABASE=app_prod\n"
     "DB_USERNAME=app_user\nDB_PASSWORD=Str0ngPassw0rd!2023\nREDIS_HOST=127.0.0.1\nREDIS_PASSWORD=null\n"
     "MAIL_HOST=smtp.mailgun.org\nMAIL_USERNAME=postmaster@mg.example.com\nMAIL_PASSWORD=8f14e45fceea167a5a36dedd4bea2543\n"
     "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
     "AWS_DEFAULT_REGION=us-east-1\n"},
    {"/.git/config", 200, "text/plain",
     "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n"
     "[remote \"origin\"]\n\turl = git@github.com:example/legacy-shop.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
     "[branch \"master\"]\n\tremote = origin\n\tmerge = refs/heads/master\n"},
    {"/.git/HEAD", 200, "text/plain", "ref: refs/heads/master\n"},
    {"/etc/passwd", 200, "text/plain",
     "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
     "bin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
     "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nmysql:x:105:109::/nonexistent:/bin/false\n"},
    {"/phpmyadmin/", 200, "text/html",
     "<html><head><title>phpMyAdmin 4.8.1</title></head><body><h1>phpMyAdmin</h1>"
     "<form method=\"post\" action=\"index.php\"><label>Username</label>"
     "<input name=\"pma_username\"><label>Password</label><input type=\"password\" name=\"pma_password\">"
     "<input type=\"submit\" value=\"Go\"></form><p>Server: db-prod-01.local (127.0.0.1)</p></body></html>"},
    {"/phpmyadmin/index.php", 200, "text/html",
     "<html><head><title>phpMyAdmin 4.8.1</title></head><body><h1>Welcome to phpMyAdmin</h1>"
     "<form method=\"post\" action=\"index.php\"><input name=\"pma_username\"><input type=\"password\" name=\"pma_password\">"
     "<input type=\"submit\" value=\"Go\"></form></body></html>"},
    {"/wp-login.php", 200, "text/html",
     "<html><head><title>Log In &lsaquo; Example Shop &#8212; WordPress</title>"
     "<meta name=\"generator\" content=\"WordPress 5.2.2\" /></head><body class=\"login\">"
     "<form name=\"loginform\" action=\"/wp-login.php\" method=\"post\">"
     "<label>Username or Email Address</label><input name=\"log\" id=\"user_login\">"
     "<label>Password</label><input type=\"password\" name=\"pwd\" id=\"user_pass\">"
     "<input type=\"submit\" name=\"wp-submit\" value=\"Log In\"></form></body></html>"},
    {"/admin", 200, "text/html",
     "<html><head><title>Administration</title></head><body><h2>Admin login</h2>"
     "<form method=\"post\" action=\"/admin/login\"><input name=\"username\" placeholder=\"username\">"
     "<input type=\"password\" name=\"password\" placeholder=\"password\">"
     "<button type=\"submit\">Sign in</button></form><small>build 2.14.3</small></body></html>"},
    {"/api/v1/users", 200, "application/json",
     "[{\"id\":1,\"username\":\"admin\",\"email\":\"admin@example.internal\",\"role\":\"superuser\","
     "\"api_token\":\"b7f3c1d2e4a596f80b1c2d3e4f5a6b7c\"},"
     "{\"id\":2,\"username\":\"j.smith\",\"email\":\"j.smith@example.internal\",\"role\":\"staff\"},"
     "{\"id\":3,\"username\":\"deploy\",\"email\":\"deploy@example.internal\",\"role\":\"service\"}]"},
    {"/robots.txt", 200, "text/plain", "User-agent: *\nDisallow: /admin\nDisallow: /backup\nDisallow: /.git\n"},
    {"/server-status", 200, "text/html",
     "<html><head><title>Apache Status</title></head><body><h1>Apache Server Status</h1>"
     "<dl><dt>Server Version</dt><dd>Apache/2.4.29 (Ubuntu)</dd><dt>Server Built</dt>"
     "<dd>2019-09-16T12:00:00</dd></dl></body></html>"},
};

const char* kNotFound =
    "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>404 Not Found</title>\n"
    "</head><body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n"
    "<hr>\n<address>Apache/2.4.29 (Ubuntu) Server at %s Port %d</address>\n</body></html>\n";

std::string lower_copy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string strip_query(const std::string& path) {
    std::size_t q = path.find('?');
    return q == std::string::npos ? path : path.substr(0, q);
}

std::string header_value(const std::string& headers, const std::string& name) {
    std::string lower_headers = lower_copy(headers);
    std::string needle = "\r\n" + lower_copy(name) + ":";
    std::size_t pos = lower_headers.find(needle);
    if (pos == std::string::npos) return std::string();
    pos += needle.size();
    std::size_t end = headers.find("\r\n", pos);
    std::string value = headers.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.erase(value.begin());
    return value;
}

// Reads a file from the decoy directory, refusing anything that escapes it.
bool read_decoy_file(const std::string& dir, const std::string& path, std::string& out) {
    std::string clean;
    for (char c : path) {
        if (c == '\\') c = '/';
        clean.push_back(c);
    }
    if (clean.find("..") != std::string::npos) return false;
    if (clean.empty() || clean[0] != '/') return false;
    std::string full = dir + clean;
    FILE* f = std::fopen(full.c_str(), "rb");
    if (f == nullptr) return false;
    char buf[4096];
    std::size_t n;
    while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) out.append(buf, n);
    std::fclose(f);
    return true;
}

}  // namespace

void handle_http(Session& s, Context& ctx) {
    // Read the request head. read_line gives us CRLF terminated lines.
    std::string line;
    std::string head;
    for (int i = 0; i < 64; ++i) {
        if (!read_line(s.fd, line, 2048)) break;
        while (!line.empty() && line.back() == '\r') line.pop_back();
        head += line;
        head += "\r\n";
        s.raw += line;
        s.raw += "\r\n";
        if (line == "\r" || line.empty()) break;
    }
    if (head.empty()) {
        tcp_close(s.fd);
        s.fd = -1;
        return;
    }

    std::string method;
    std::string target;
    {
        std::size_t sp1 = head.find(' ');
        std::size_t sp2 = head.find(' ', sp1 == std::string::npos ? 0 : sp1 + 1);
        if (sp1 != std::string::npos) {
            method = head.substr(0, sp1);
            target = head.substr(sp1 + 1, sp2 == std::string::npos ? std::string::npos : sp2 - sp1 - 1);
        }
    }

    std::string user_agent = header_value(head, "User-Agent");
    std::string path = strip_query(target);

    // Consume a request body when the client declared one, so a POST is fully
    // logged and the client does not get a reset mid upload.
    int content_length = 0;
    {
        std::string cl = header_value(head, "Content-Length");
        if (!cl.empty()) content_length = std::atoi(cl.c_str());
    }
    if (content_length > 0) {
        int remaining = content_length;
        char buf[2048];
        while (remaining > 0 && s.raw.size() < s.max_bytes) {
            int want = remaining > static_cast<int>(sizeof(buf)) ? static_cast<int>(sizeof(buf)) : remaining;
            int n = tcp_recv(s.fd, buf, want);
            if (n <= 0) break;
            s.raw.append(buf, static_cast<std::size_t>(n));
            remaining -= n;
        }
    }

    ctx.maybe_slow();

    std::string body;
    int status = 404;
    std::string content_type = "text/html";
    std::string lower_path = lower_copy(path);

    std::string decoy_dir = ctx.cfg.get("http", "decoy_dir", "");
    if (!decoy_dir.empty()) {
        std::string file_body;
        if (read_decoy_file(decoy_dir, path, file_body)) {
            body = file_body;
            status = 200;
            content_type = "text/plain";
        }
    }

    if (body.empty()) {
        for (const auto& d : kDecoys) {
            std::string dp = lower_copy(d.path);
            bool match = (lower_path == dp);
            if (!match && !dp.empty() && dp.back() == '/' && lower_path.rfind(dp, 0) == 0) match = true;
            if (match) {
                body = d.body;
                status = d.status;
                content_type = d.content_type;
                break;
            }
        }
    }

    if (body.empty()) {
        char buf[512];
        std::snprintf(buf, sizeof(buf), kNotFound, "127.0.0.1", s.port);
        body = buf;
        status = 404;
    }

    const char* reason = status == 200 ? "OK" : "Not Found";
    char head_buf[512];
    std::snprintf(head_buf, sizeof(head_buf),
                  "HTTP/1.1 %d %s\r\nDate: %s\r\nServer: Apache/2.4.29 (Ubuntu)\r\n"
                  "Content-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                  status, reason, "Thu, 11 Dec 2025 00:00:00 GMT", content_type.c_str(), body.size());
    s.send(std::string(head_buf) + body);

    Event e;
    e.ts = now_iso8601();
    e.ip = s.ip;
    e.port = s.port;
    e.service = "http";
    e.bytes = static_cast<int>(s.raw.size());
    e.text = to_printable(s.raw, 1024);
    e.hex = to_hex(s.raw);
    e.path = target;
    e.user_agent = user_agent;
    e.command = method + " " + target;
    ctx.emit(e);

    tcp_close(s.fd);
    s.fd = -1;
}

}  // namespace hp
