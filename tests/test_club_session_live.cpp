// club.room contract: SESSION_* ≠ DATA_WRITE; session store start/get/stop.
#include <cassert>
#include <filesystem>
#include <iostream>

#include "session_store.hpp"
#include "plna/ipc/capability.hpp"

namespace fs = std::filesystem;

int main() {
  auto need_start = plna::ipc::RequiredPermission("plna.service.datad/v1",
                                                  "session.pc.start");
  assert(need_start && *need_start == "plna.permission.SESSION_WRITE");
  auto need_get =
      plna::ipc::RequiredPermission("plna.service.datad/v1", "session.pc.get");
  assert(need_get && *need_get == "plna.permission.SESSION_READ");
  auto need_stop =
      plna::ipc::RequiredPermission("plna.service.datad/v1", "session.pc.stop");
  assert(need_stop && *need_stop == "plna.permission.SESSION_WRITE");
  auto need_exec =
      plna::ipc::RequiredPermission("plna.service.datad/v1", "exec");
  assert(need_exec && *need_exec == "plna.permission.DATA_WRITE");
  assert(*need_start != *need_exec);

  const fs::path tmp = fs::temp_directory_path() / "plna-club-session-live";
  fs::remove_all(tmp);
  plna::datad::SessionStore store(tmp);
  const std::int64_t t0 = 1'700'000'000;
  auto st = store.Start("vip-12", "pc-1", 120, t0);
  assert(st.ok && st.body.value("active", false));
  auto gt = store.Get("vip-12", "pc-1", t0 + 1);
  assert(gt.ok && gt.body.value("active", false));
  auto sp = store.Stop("vip-12", "pc-1", t0 + 2);
  assert(sp.ok && !sp.body.value("active", true));
  fs::remove_all(tmp);

  std::cout << "test_club_session_live OK\n";
  return 0;
}
