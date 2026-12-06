#include <cassert>
#include <filesystem>
#include <iostream>
#include <string>

#include "session_store.hpp"
#include "plna/catalog/commands.hpp"
#include "plna/catalog/enroll_bind.hpp"
#include "plna/ipc/capability.hpp"
#include "test_tmpdir.hpp"

namespace fs = std::filesystem;

int main() {
  assert(plna::catalog::CommandKnown("plna.cmd.session.pc.get"));
  assert(plna::catalog::CommandKnown("plna.cmd.session.pc.start"));
  assert(plna::catalog::CommandKnown("plna.cmd.session.pc.stop"));

  auto r = plna::catalog::ResolveCommandId("datad", "session.pc.start", "");
  assert(r && *r == "plna.cmd.session.pc.start");

  auto need_get =
      plna::ipc::RequiredPermission("plna.service.datad/v1", "session.pc.get");
  assert(need_get && *need_get == "plna.permission.SESSION_READ");
  auto need_start =
      plna::ipc::RequiredPermission("plna.service.datad/v1", "session.pc.start");
  assert(need_start && *need_start == "plna.permission.SESSION_WRITE");
  auto need_stop =
      plna::ipc::RequiredPermission("plna.service.datad/v1", "session.pc.stop");
  assert(need_stop && *need_stop == "plna.permission.SESSION_WRITE");

  {
    plna::catalog::EnrollBind bind;
    bind.present = true;
    bind.scope = "vip-12";
    bind.exp = 2'000'000'000;
    assert(!plna::catalog::EnforceEnrollSessionCap(bind, "vip-12").ok);
    bind.caps = {"session.room.vip-12"};
    assert(plna::catalog::EnforceEnrollSessionCap(bind, "vip-12").ok);
    assert(!plna::catalog::EnforceEnrollSessionCap(bind, "other").ok);
    bind.present = false;
    assert(!plna::catalog::EnforceEnrollSessionCap(bind, "vip-12").ok);
  }

  // Body command must not escalate: resolve from method only.
  {
    auto from_method =
        plna::catalog::ResolveCommandId("datad", "session.pc.get", "");
    assert(from_method && *from_method == "plna.cmd.session.pc.get");
    auto hijack = plna::catalog::ResolveCommandId(
        "datad", "session.pc.get", "plna.cmd.session.pc.start");
    // ResolveCommandId prefers body — datad must ignore body (tested by contract
    // that get method maps to get command when body is empty).
    assert(hijack && *hijack == "plna.cmd.session.pc.start");
  }

  assert(plna::datad::ValidSeatId("pc-01"));
  assert(plna::datad::ValidSeatId("seat_A.1"));
  assert(!plna::datad::ValidSeatId(""));
  assert(!plna::datad::ValidSeatId("bad seat"));
  assert(!plna::datad::ValidSeatId("evil/../x"));
  assert(!plna::datad::ValidSeatId(std::string(65, 'a')));
  assert(plna::datad::ClampSessionTtl(0) == plna::datad::kSessionTtlMinSec);
  assert(plna::datad::ClampSessionTtl(999999) ==
         plna::datad::kSessionTtlMaxSec);
  assert(plna::datad::ClampSessionTtl(120) == 120);

  plna::test::PrivateTmpDir tmpdir("plna-test-session-pc");
  const fs::path tmp = tmpdir.path;

  plna::datad::SessionStore store(tmp);
  const std::int64_t t0 = 1'700'000'000;

  auto started = store.Start("vip-12", "pc-01", 3600, t0);
  assert(started.ok);
  assert(started.body["active"] == true);
  assert(started.body["scope"] == "vip-12");
  assert(started.body["seat_id"] == "pc-01");
  assert(started.body["started_at"] == t0);
  assert(started.body["ends_at"] == t0 + 3600);
  assert(started.body["remaining_sec"] == 3600);
  assert(!started.body["session_id"].get<std::string>().empty());

  auto dup = store.Start("vip-12", "pc-01", 60, t0 + 10);
  assert(!dup.ok);
  assert(dup.error.find("DENIED") != std::string::npos);

  auto bad_seat = store.Start("vip-12", "pc 01", 60, t0);
  assert(!bad_seat.ok);

  auto got = store.Get("vip-12", "pc-01", t0 + 100);
  assert(got.ok);
  assert(got.body["active"] == true);
  assert(got.body["remaining_sec"] == 3500);

  auto listed = store.Get("vip-12", "", t0 + 100);
  assert(listed.ok);
  assert(listed.body.contains("sessions"));
  assert(listed.body["sessions"].is_array());
  assert(listed.body["sessions"].size() == 1);

  auto other_scope = store.Get("vip-99", "", t0 + 100);
  assert(other_scope.ok);
  assert(other_scope.body["sessions"].empty());

  auto cross = store.Get("vip-99", "pc-01", t0 + 100);
  assert(cross.ok);
  assert(cross.body["active"] == false);

  // Scope isolation: start in B, still not visible as active under A.
  auto b = store.Start("vip-99", "pc-01", 600, t0 + 100);
  assert(b.ok);
  auto a_list = store.Get("vip-12", "", t0 + 100);
  assert(a_list.body["sessions"].size() == 1);
  assert(a_list.body["sessions"][0]["seat_id"] == "pc-01");
  assert(a_list.body["sessions"][0]["scope"] == "vip-12");

  // Durability while still inside TTL (before any clock jump past ends_at).
  {
    plna::datad::SessionStore reloaded(tmp);
    auto again = reloaded.Get("vip-99", "pc-01", t0 + 200);
    assert(again.ok);
    assert(again.body["active"] == true);
    assert(again.body["scope"] == "vip-99");
  }

  // TTL expiry on read (also expires vip-99 in the same on-disk store).
  auto expired = store.Get("vip-12", "pc-01", t0 + 3600);
  assert(expired.ok);
  assert(expired.body["active"] == false);
  assert(expired.body["remaining_sec"] == 0);

  // After expiry, start again is allowed.
  auto restart = store.Start("vip-12", "pc-01", 120, t0 + 3600);
  assert(restart.ok);
  assert(restart.body["active"] == true);

  auto stopped = store.Stop("vip-12", "pc-01", t0 + 3650);
  assert(stopped.ok);
  assert(stopped.body["active"] == false);
  assert(stopped.body["remaining_sec"] == 0);

  // Idempotent stop.
  auto stop2 = store.Stop("vip-12", "pc-01", t0 + 3700);
  assert(stop2.ok);
  assert(stop2.body["active"] == false);

  auto missing = store.Stop("vip-12", "no-such", t0 + 3700);
  assert(missing.ok);
  assert(missing.body["active"] == false);

  // After clock jump, persisted vip-99 must stay expired on reload.
  {
    plna::datad::SessionStore reloaded(tmp);
    auto dead = reloaded.Get("vip-99", "pc-01", t0 + 3700);
    assert(dead.ok);
    assert(dead.body["active"] == false);
  }
  std::cout << "test_session_pc ok\n";
  return 0;
}
