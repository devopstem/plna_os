#include <sys/socket.h>

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

#include "db_store.hpp"
#include "session_store.hpp"
#include "plna/catalog/commands.hpp"
#include "plna/catalog/enroll_bind.hpp"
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

std::int64_t NowUnix() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

bool IsSessionMethod(std::string_view method) {
  return method == "session.pc.get" || method == "session.pc.start" ||
         method == "session.pc.stop" || method.rfind("plna.cmd.session.pc.", 0) == 0;
}

plna::ipc::Response HandleSession(plna::datad::SessionStore& sessions,
                                  const plna::ipc::BackendRequest& req,
                                  const fs::path& root) {
  plna::ipc::Response resp;
  resp.id = req.id;

  const auto now = NowUnix();
  plna::catalog::EnrollBind bind;
  auto bl = plna::catalog::VerifyPersistedEnroll(root, now, &bind);
  if (!bl.ok) {
    resp.ok = false;
    resp.error = bl.error;
    return resp;
  }

  // Fail closed without enroll (unlike generic SQL). PLNA_DEMO=1 lab only.
  if (!bind.present) {
    const char* demo = std::getenv("PLNA_DEMO");
    if (!(demo && demo[0] == '1' && demo[1] == '\0')) {
      resp.ok = false;
      resp.error = "DENIED: enroll missing";
      return resp;
    }
  }

  std::string scope;
  auto sc = plna::catalog::EnforceEnrollScope(
      bind, req.body.value("scope", ""), now, &scope);
  if (!sc.ok) {
    resp.ok = false;
    resp.error = sc.error;
    return resp;
  }

  // Demo unenrolled path skips cap; enrolled always needs session.* cap.
  if (bind.present) {
    auto cap = plna::catalog::EnforceEnrollSessionCap(bind, scope);
    if (!cap.ok) {
      resp.ok = false;
      resp.error = cap.error;
      return resp;
    }
  }

  // Resolve from method only — never let body command escalate DATA_READ→WRITE.
  const std::string body_cmd =
      req.body.value("command", req.body.value("cmd", ""));
  const auto resolved =
      plna::catalog::ResolveCommandId("datad", req.method, /*body_command=*/"");
  if (!resolved) {
    resp.ok = false;
    resp.error = "DENIED: unknown or non-catalog session command";
    return resp;
  }
  if (!body_cmd.empty() && body_cmd != *resolved) {
    resp.ok = false;
    resp.error = "DENIED: body command must match method";
    return resp;
  }

  const std::string seat_id = req.body.value("seat_id", "");
  std::int64_t ttl_sec = plna::datad::kSessionTtlDefaultSec;
  if (req.body.contains("ttl_sec") && req.body["ttl_sec"].is_number_integer()) {
    ttl_sec = req.body["ttl_sec"].get<std::int64_t>();
  }

  plna::datad::SessionResult sr;
  if (*resolved == "plna.cmd.session.pc.get") {
    sr = sessions.Get(scope, seat_id, now);
  } else if (*resolved == "plna.cmd.session.pc.start") {
    sr = sessions.Start(scope, seat_id, ttl_sec, now);
  } else if (*resolved == "plna.cmd.session.pc.stop") {
    sr = sessions.Stop(scope, seat_id, now);
  } else {
    resp.ok = false;
    resp.error = "DENIED: unhandled session command";
    return resp;
  }

  if (!sr.ok) {
    resp.ok = false;
    resp.error = sr.error;
    return resp;
  }
  resp.ok = true;
  resp.body = std::move(sr.body);
  resp.body["command"] = *resolved;
  return resp;
}

plna::ipc::Response Handle(plna::datad::DbStore& store,
                           plna::datad::SessionStore& sessions,
                           const plna::ipc::BackendRequest& req,
                           const fs::path& root) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    if (IsSessionMethod(req.method)) {
      return HandleSession(sessions, req, root);
    }

    const auto params = req.body.value("params", nlohmann::json::object());
    if (req.method == "ensure_schema") {
      resp.body =
          store.EnsureSchema(req.package, req.body.at("sql").get<std::string>());
      resp.ok = true;
    } else if (req.method == "exec") {
      resp.body = store.Exec(req.package, req.body.at("sql").get<std::string>(),
                             params);
      resp.ok = true;
    } else if (req.method == "query") {
      resp.body = store.Query(req.package, req.body.at("sql").get<std::string>(),
                              params);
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
  plna::datad::SessionStore sessions(root / "data" / "system" / "sessions");
  const auto sock = (root / "run" / "plna-ipc" / "datad.sock").string();
  {
    const std::string boot_secret = plna::ipc::DefaultIpcSecret();
    if (!plna::ipc::ScaffoldIpcSecretAllowed(boot_secret)) {
      std::cerr << "datad: DENIED default plna-dev-secret "
                   "(set PLNA_IPC_SECRET, or PLNA_DEMO=1 for scaffold)\n";
      return 2;
    }
  }

  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) {
    std::cerr << "datad: listen failed on " << sock << "\n";
    return 1;
  }

  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::cout << "datad: listening on " << sock << std::endl;
  std::cout << "datad: db root " << db_root << std::endl;
  std::cout << "datad: sessions "
            << (root / "data" / "system" / "sessions") << std::endl;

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
      if (!plna::ipc::AcceptBrokerPeer(cfd)) {
        resp.ok = false;
        resp.error = "DENIED: peer not ipcd";
      } else {
      auto req = plna::ipc::ParseBackendRequest(raw);
      const std::string secret = plna::ipc::DefaultIpcSecret();
      if (!plna::ipc::VerifyBackendGateway(req.id, req.package, req.method,
                                          req.gateway, secret)) {
        resp.ok = false;
        resp.id = req.id;
        resp.error = "DENIED: backend gateway (call via ipcd)";
      } else {
        resp = Handle(store, sessions, req, root);
      }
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

}  // namespace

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
