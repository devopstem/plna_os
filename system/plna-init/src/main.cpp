#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "plna/harden/selfcheck.hpp"

namespace fs = std::filesystem;

namespace {

struct BootConfig {
  fs::path root = "sysroot";
  bool host_mode = true;
  bool strict = false;  // fail-closed on selfcheck
  bool run_selfcheck = true;
};

void EnsureHierarchy(const fs::path& root) {
  const std::vector<fs::path> dirs = {
      root / "system" / "bin",
      root / "system" / "lib",
      root / "system" / "etc",
      root / "plna" / "keys" / "publishers",
      root / "plna" / "themes",
      root / "plna" / "voice",
      root / "plna" / "iot" / "boards",
      root / "apps",
      root / "data" / "apps",
      root / "data" / "system" / "packages",
      root / "data" / "db",
      root / "data" / "db" / "apps",
      root / "data" / "cache",
      root / "data" / "app-images",
      root / "security" / "mac",
      root / "security" / "caps",
      root / "security" / "attest",
      root / "run" / "plna-ipc",
      root / "run" / "plna-app-ipc",
      root / "tmp",
  };
  for (const auto& d : dirs) {
    fs::create_directories(d);
  }
}

void WriteBootStamp(const fs::path& root, bool selfcheck_ok) {
  std::ofstream out(root / "run" / "plna-init.boot");
  out << "plna-init host scaffold booted\n";
  out << "selfcheck=" << (selfcheck_ok ? "pass" : "fail") << "\n";
}

void PrintBanner(const BootConfig& cfg) {
  std::cout
      << "╔══════════════════════════════════════╗\n"
      << "║         PLNA OS  ·  plna-init        ║\n"
      << "║      Security by devopstem           ║\n"
      << "╚══════════════════════════════════════╝\n"
      << "mode: " << (cfg.host_mode ? "host-scaffold" : "device") << "\n"
      << "strict: " << (cfg.strict ? "yes" : "no") << "\n"
      << "root: " << cfg.root << "\n";
}

}

int main(int argc, char** argv) {
  BootConfig cfg;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--root" && i + 1 < argc) {
      cfg.root = argv[++i];
    } else if (a == "--strict") {
      cfg.strict = true;
    } else if (a == "--no-selfcheck") {
      cfg.run_selfcheck = false;
    } else if (a == "--device") {
      cfg.host_mode = false;
      cfg.strict = true;
    } else if (a == "--help") {
      std::cout << "plna-init [--root <sysroot>] [--strict] [--device] "
                   "[--no-selfcheck]\n";
      return 0;
    }
  }

  try {
    PrintBanner(cfg);
    std::cout << "[init] preparing filesystem hierarchy...\n";
    EnsureHierarchy(cfg.root);
    std::cout << "[init] hierarchy ready\n";

    bool selfcheck_ok = true;
    if (cfg.run_selfcheck) {
      std::cout << "[init] hard-core selfcheck...\n";
      const auto report =
          plna::harden::RunSelfCheck(cfg.root.string(), cfg.strict);
      for (const auto& it : report.items) {
        std::cout << "  " << (it.ok ? "OK  " : "FAIL") << " " << it.id << " — "
                  << it.detail << "\n";
      }
      selfcheck_ok = report.ok;
      if (!selfcheck_ok) {
        std::cerr << "[init] SELFCHECK FAIL\n";
        if (cfg.strict) {
          WriteBootStamp(cfg.root, false);
          std::cerr << "[init] fail-closed (--strict): refusing boot continue\n";
          return 1;
        }
        std::cerr << "[init] continuing (non-strict scaffold)\n";
      } else {
        std::cout << "[init] SELFCHECK PASS\n";
      }
    }

    WriteBootStamp(cfg.root, selfcheck_ok);
    std::cout << "[init] sockets under " << (cfg.root / "run" / "plna-ipc")
              << "\n";
    std::cout << "[init] start next: ipcd, brokers, plna-shell\n";
    std::cout << "[init] host scaffold complete (not PID 1)\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "plna-init fatal: " << ex.what() << "\n";
    return 1;
  }
}
