#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#include "common.hpp"
#include "config.hpp"
#include "control.hpp"
#include "enrich.hpp"
#include "exporter.hpp"
#include "feed.hpp"
#include "logger.hpp"
#include "net.hpp"
#include "services.hpp"
#include "uploader.hpp"

namespace {

std::atomic<bool> g_running{true};
std::atomic<int> g_handlers{0};

void on_signal(int) { g_running.store(false); }

void usage() {
    std::cout <<
R"(honeypot-cpp - low interaction sensor

  --config PATH      config file (default ./config.ini)
  --data-dir PATH    override the data directory from the config
  --export [DAY]     write the CSV for DAY (default today) and exit
  --export-all       write one CSV per captured day and exit
  --no-uploader      run without the ingest uploader
  --no-feed          run without the daily threat feed
  --no-dashboard     run without the web dashboard
  --dashboard-port N port for the dashboard (default from [control] port)
  --help             this text

Nothing received is ever executed. The services answer with fixed banners and
decoy content, and every byte is written to a JSONL log under the data dir.
)";
}

struct ListenerSpec {
    std::string service;
    int port;
};

void serve_connection(int fd, std::string ip, int port, const std::string& service, hp::Context& ctx) {
    hp::Session s;
    s.fd = fd;
    s.ip = ip;
    s.port = port;
    s.service = service;
    s.timeout_ms = ctx.cfg.get_int("limits", "idle_timeout_sec", 30) * 1000;
    if (s.timeout_ms < 1000) s.timeout_ms = 30000;
    s.max_bytes = static_cast<std::size_t>(ctx.cfg.get_int("limits", "max_bytes_per_conn", 65536));
    hp::set_socket_timeout(fd, s.timeout_ms);

    try {
        if (service == "ssh") hp::handle_ssh(s, ctx);
        else if (service == "http") hp::handle_http(s, ctx);
        else if (service == "mysql") hp::handle_mysql(s, ctx);
        else if (service == "redis") hp::handle_redis(s, ctx);
    } catch (...) {
        // A sensor that dies on a malformed packet is useless.
    }
    if (s.fd >= 0) hp::tcp_close(s.fd);
    if (ctx.limiter != nullptr) ctx.limiter->release(ip);
    g_handlers.fetch_sub(1);
}

void listener_loop(hp::Context& ctx, ListenerSpec spec, int listen_fd) {
    int max_handlers = ctx.cfg.get_int("limits", "max_handlers", 64);
    while (g_running.load()) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(listen_fd, &rf);
        timeval tv;
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        int sel = select(listen_fd + 1, &rf, nullptr, nullptr, &tv);
        if (sel <= 0) continue;

        std::string ip;
        int fd = hp::tcp_accept(listen_fd, ip);
        if (fd < 0) continue;

        if (g_handlers.load() >= max_handlers) {
            hp::Event e;
            e.ts = hp::now_iso8601();
            e.ip = ip;
            e.port = spec.port;
            e.service = spec.service;
            e.text = "connection dropped: handler limit reached";
            e.category = "capacity";
            ctx.emit(e);
            hp::tcp_close(fd);
            continue;
        }

        if (ctx.limiter != nullptr && !ctx.limiter->allow(ip)) {
            hp::Event e;
            e.ts = hp::now_iso8601();
            e.ip = ip;
            e.port = spec.port;
            e.service = spec.service;
            e.text = "connection dropped: per address rate limit";
            e.category = "rate_limited";
            e.rate_limited = true;
            ctx.emit(e);
            hp::tcp_close(fd);
            continue;
        }

        g_handlers.fetch_add(1);
        std::thread(serve_connection, fd, ip, spec.port, spec.service, std::ref(ctx)).detach();
    }
}

void export_loop(std::string log_dir, std::string out_dir) {
    for (;;) {
        for (int i = 0; i < 3600 && g_running.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
        if (!g_running.load()) return;
        int rows = 0;
        std::string err;
        if (hp::Exporter::export_day(log_dir, out_dir, hp::now_day(), rows, err)) {
            std::cout << "export: captured-" << hp::now_day() << ".csv (" << rows << " rows)\n";
        }
    }
}

}  // namespace

int main(int argc, char** argv) {
    std::string config_path = "config.ini";
    std::string data_dir_override;
    bool do_export = false;
    bool export_all = false;
    std::string export_day;
    bool enable_uploader = true;
    bool enable_feed = true;
    bool enable_dashboard = true;
    int dashboard_port = 0;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            usage();
            return 0;
        } else if (arg == "--config" && i + 1 < argc) {
            config_path = argv[++i];
        } else if (arg == "--data-dir" && i + 1 < argc) {
            data_dir_override = argv[++i];
        } else if (arg == "--export") {
            do_export = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') export_day = argv[++i];
        } else if (arg == "--export-all") {
            do_export = true;
            export_all = true;
        } else if (arg == "--no-uploader") {
            enable_uploader = false;
        } else if (arg == "--no-feed") {
            enable_feed = false;
        } else if (arg == "--no-dashboard") {
            enable_dashboard = false;
        } else if (arg == "--dashboard-port" && i + 1 < argc) {
            dashboard_port = std::atoi(argv[++i]);
        } else {
            std::cerr << "unknown argument: " << arg << "\n\n";
            usage();
            return 2;
        }
    }

    hp::Config cfg;
    std::string err;
    if (!cfg.load(config_path, err)) {
        std::cerr << "honeypot: " << err << "\n";
        return 1;
    }

    std::string data_dir = data_dir_override.empty() ? cfg.get("general", "data_dir", "./data") : data_dir_override;
    std::string log_dir = data_dir + "/logs";
    std::string export_dir = cfg.get("general", "export_dir", data_dir + "/exports");

    if (do_export) {
        int rows = 0;
        int files = 0;
        std::string export_err;
        bool ok = export_all ? hp::Exporter::export_all(log_dir, export_dir, files, rows, export_err)
                             : hp::Exporter::export_day(log_dir, export_dir,
                                                        export_day.empty() ? hp::now_day() : export_day, rows,
                                                        export_err);
        if (!ok) {
            std::cerr << "export failed: " << export_err << "\n";
            return 1;
        }
        std::cout << "exported " << rows << " rows" << (export_all ? " across " + std::to_string(files) + " days" : "")
                  << " to " << export_dir << "\n";
        return 0;
    }

    hp::Logger log;
    if (!log.open(log_dir, err)) {
        std::cerr << "honeypot: " << err << "\n";
        return 1;
    }

    hp::RateLimiter limiter(cfg.get_int("limits", "max_conn_per_ip_per_min", 30),
                            cfg.get_int("limits", "max_concurrent_per_ip", 4));

    hp::Enricher geo(cfg.get_bool("enrichment", "enabled", true),
                     cfg.get("enrichment", "endpoint",
                             "http://ip-api.com/json/{ip}?fields=status,country,countryCode,as,asname,isp"),
                     cfg.get_int("enrichment", "timeout_ms", 1500), data_dir + "/geo-cache.txt");

    hp::Context ctx;
    ctx.cfg = cfg;
    ctx.log = &log;
    ctx.limiter = &limiter;
    ctx.geo = &geo;
    ctx.running = &g_running;
    ctx.data_dir = data_dir;
    ctx.slow_mode = cfg.get_bool("general", "slow_mode", false);
    ctx.slow_min_ms = cfg.get_int("general", "slow_min_ms", 200);
    ctx.slow_max_ms = cfg.get_int("general", "slow_max_ms", 1200);

    std::string host = cfg.get("general", "listen_host", "0.0.0.0");
    std::vector<ListenerSpec> specs;
    const char* names[] = {"ssh", "http", "mysql", "redis"};
    for (const char* name : names) {
        int port = cfg.get_int("ports", name, 0);
        if (port > 0) specs.push_back({name, port});
    }
    if (specs.empty()) {
        std::cerr << "honeypot: no ports configured under [ports]\n";
        return 1;
    }

    std::vector<std::pair<int, ListenerSpec>> listeners;
    for (const auto& spec : specs) {
        std::string listen_err;
        int fd = hp::tcp_listen(host, spec.port, listen_err);
        if (fd < 0) {
            std::cerr << "honeypot: " << spec.service << ": " << listen_err << "\n";
            continue;
        }
        listeners.emplace_back(fd, spec);
        std::cout << "listening: " << spec.service << " on " << host << ":" << spec.port << "\n";
    }
    if (listeners.empty()) {
        std::cerr << "honeypot: could not bind any port\n";
        return 1;
    }

    if (enable_dashboard && cfg.get_bool("control", "enabled", true)) {
        hp::ControlOptions control;
        control.host = cfg.get("control", "host", "127.0.0.1");
        control.port = dashboard_port > 0 ? dashboard_port : cfg.get_int("control", "port", 8081);
        control.web_dir = cfg.get("control", "web_dir", "");
        control.token = cfg.get("control", "token", "");
        control.log_dir = log_dir;
        control.data_dir = data_dir;
        control.export_dir = export_dir;
        control.cfg = cfg;
        for (const auto& l : listeners) control.listeners.emplace_back(l.second.service, l.second.port);
        std::string control_err;
        if (!hp::start_control(control, g_running, control_err)) {
            std::cerr << "honeypot: dashboard not started: " << control_err << "\n";
        }
    }

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    hp::Uploader uploader(cfg, log_dir, data_dir);
    hp::ThreatFeed feed(cfg, data_dir);

    std::vector<std::thread> threads;
    for (auto& l : listeners) {
        threads.emplace_back(listener_loop, std::ref(ctx), l.second, l.first);
    }
    if (enable_uploader) threads.emplace_back([&]() { uploader.run(g_running); });
    if (enable_feed) threads.emplace_back([&]() { feed.run(g_running); });
    if (cfg.get_bool("general", "export_daily", true)) {
        threads.emplace_back(export_loop, log_dir, export_dir);
    }

    std::cout << "honeypot-cpp running, data dir " << data_dir << "\n";
    while (g_running.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    std::cout << "shutting down\n";
    for (auto& l : listeners) hp::tcp_close(l.first);
    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }
    geo.save_cache();
    return 0;
}
