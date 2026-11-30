#include <sys/socket.h>

#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

#include "db_store.hpp"
#include "plna/ipc/frame.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"

namespace fs = std::filesystem;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void OnSignal(int) { g_stop = 1; }

void Usage() {
  std::cerr << "datad — SQLite broker (apps never open DB files)\n"
            << "  datad serve --root <sysroot>\n";
}

plna::ipc::Response Handle(plna::datad::DbStore& store,
                           const plna::ipc::BackendRequest& req) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    const auto params = req.body.value("params", nlohmann::json::object());
    if (req.method == "ensure_schema") {
      resp.body = store.EnsureSchema(req.package, req.body.at("sql").get<std::string>());
      resp.ok = true;
    } else if (req.method == "exec") {
      resp.body = store.Exec(req.package, req.body.at("sql").get<std::string>(), params);
      resp.ok = true;
    } else if (req.method == "query") {
      resp.body = store.Query(req.package, req.body.at("sql").get<std::string>(), params);
      resp.ok = true;
    } else {
      resp.ok = false;
      resp.error = "unknown method: " + req.method;
    }
  } catch (const std::exception& ex) {
    resp.ok = false;
    resp.error = ex.what();
  }
  return resp;
}

int CmdServe(const std::vector<std::string>& args) {
  fs::path root = "sysroot";
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size()) root = args[++i];
  }

  const auto db_root = root / "data" / "db" / "apps";
  fs::create_directories(db_root);
  fs::create_directories(root / "run" / "plna-ipc");

  plna::datad::DbStore store(db_root);
  const auto sock = (root / "run" / "plna-ipc" / "datad.sock").string();
  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) {
    std::cerr << "datad: listen failed on " << sock << "\n";
    return 1;
  }

  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::cout << "datad: listening on " << sock << std::endl;
  std::cout << "datad: db root " << db_root << std::endl;

  while (!g_stop) {
    const int cfd = ::accept(lfd, nullptr, nullptr);
    if (cfd < 0) {
      if (g_stop) break;
      continue;
    }
    std::string raw;
    if (!plna::ipc::ReadFrame(cfd, raw)) {
      plna::ipc::CloseFd(cfd);
      continue;
    }
    plna::ipc::Response resp;
    try {
      auto req = plna::ipc::ParseBackendRequest(raw);
      const std::string secret = plna::ipc::DefaultIpcSecret();
      if (!plna::ipc::VerifyBackendGateway(req.id, req.package, req.method,
                                              req.gateway, secret)) {
        resp.ok = false;
        resp.id = req.id;
        resp.error = "DENIED: backend gateway (call via ipcd)";
      } else {
        resp = Handle(store, req);
      }
    } catch (const std::exception& ex) {
      resp.ok = false;
      resp.error = std::string("bad backend request: ") + ex.what();
    }
    plna::ipc::WriteFrame(cfd, plna::ipc::SerializeResponse(resp));
    plna::ipc::CloseFd(cfd);
  }

  plna::ipc::CloseFd(lfd);
  fs::remove(sock);
  return 0;
}

}

int main(int argc, char** argv) {
  if (argc < 2) {
    Usage();
    return 2;
  }
  std::string cmd = argv[1];
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i) args.emplace_back(argv[i]);
  try {
    if (cmd == "serve") return CmdServe(args);
    Usage();
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "datad: " << ex.what() << "\n";
    return 1;
  }
}
