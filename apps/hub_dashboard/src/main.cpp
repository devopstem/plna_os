// com.plna.hub.dashboard — enroll mint/list + hub store (ADR-011 / ADR-013).
// Security by devopstem. Store + enroll mint use plna::sdk::Client → ipcd only.
// Apps never open site-hub.seed; securityd signs enrolls in-process.
#include <algorithm>
#include <cairo/cairo.h>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <poll.h>
#include <string>
#include <string_view>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_set>
#include <vector>
#include <wayland-client.h>

#include <nlohmann/json.hpp>

#include "plna/catalog/enroll_bind.hpp"
#include "plna/ipc/client.hpp"
#include "plna/ipc/socket_util.hpp"
#include "plna/sdk/client.hpp"

#include "qrcodegen.hpp"
#include "xdg-shell-client-protocol.h"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace fs = std::filesystem;

namespace {

constexpr int kW = 1100;
constexpr int kH = 700;
constexpr int kSideW = 208;
constexpr int kContentX = 228;
constexpr int kNavY0 = 84;
constexpr int kNavH = 32;
constexpr int kNavGap = 4;
constexpr int kNavCount = 6;
constexpr int kListX = kContentX;
constexpr int kListW = 520;
constexpr int kCardH = 72;
constexpr int kCardGap = 10;
constexpr int kBtnX = 780;
constexpr int kBtnW = 280;
constexpr int kBtnH = 40;
constexpr int kBtn1 = 160;
constexpr int kBtn2 = 214;
constexpr int kBtn3 = 268;
constexpr int kBtn4 = 322;
constexpr int kMaxRows = 8;
constexpr std::size_t kMaxCatalog = 256;
// Hub Home cells (curated — not a file manager).
constexpr int kHubCellW = 250;
constexpr int kHubCellH = 168;
constexpr int kHubCols = 3;
constexpr int kHubGap = 18;
constexpr int kHubGridY = 130;
constexpr int kHubCellCount = 6;

constexpr const char kStored[] = "plna.service.stored/v1";
constexpr const char kNetd[] = "plna.service.netd/v1";
constexpr const char kUpdated[] = "plna.service.updated/v1";
constexpr const char kSecurityd[] = "plna.service.securityd/v1";
constexpr const char kStoreRead[] = "plna.permission.STORE_READ";
constexpr const char kStoreWrite[] = "plna.permission.STORE_WRITE";
constexpr const char kNetwork[] = "plna.permission.NETWORK";
constexpr const char kSysUpdate[] = "plna.permission.SYSTEM_UPDATE";
constexpr const char kEnrollMint[] = "plna.permission.ENROLL_MINT";

// Sidebar: Home · Installed · Catalog · Updates · Enroll · Settings.
enum class DashNav { Home, Installed, Catalog, Updates, Enroll, Settings };
enum class EnrollFocus { Profiles, Rooms, Fleet };  // mint / room catalog / TOFU kill-switch

enum class LinkState { Unknown, Online, Offline };

struct Options {
  std::string enrolls_dir = "data/hub/enrolls";
  std::string hub_id = "site-hub-1";
  std::string hub_ipv4;  // filled via netd ifaces (LAN); 127.0.0.1 fallback
  int hub_port = 8743;   // plna-stored default
  std::string role = "club.room";
  std::string site = "demo-site";
  std::string scope = "room-1";
  std::string name = "Room 1";
  int ttl_sec = 300;
  std::string root;
  std::string token;
  bool headless_list = false;
  bool headless_mint = false;
  bool headless_revoke = false;
  bool headless_rotate = false;
  bool store_list = false;
  bool store_install = false;
  bool store_ingest = false;
  std::string install_id;
  std::string install_ver;
  std::string ingest_path;
  std::string revoke_pub;
  std::string revoke_scope;
};

struct EnrollPreset {
  const char* role;
  const char* scope;
  const char* name;
  const char* label;
};

constexpr EnrollPreset kPresets[] = {
    {"club.room", "vip-12", "VIP 12", "Club room"},
    {"retail.self_checkout", "sco-03", "SCO 03", "Retail SCO"},
    {"retail.pos", "pos-01", "POS 01", "Retail POS"},
    {"home.zone", "zone-a", "Zone A", "Home zone"},
};
constexpr int kPresetCount = static_cast<int>(sizeof(kPresets) / sizeof(kPresets[0]));

struct StorePkg {
  std::string id;
  std::string version;
  std::string publisher;
};

struct FleetRow {
  std::string scope;
  std::string device_pub_hex;  // 64 hex; never log full in UI status
  std::int64_t bound_at = 0;
  bool revoked = false;
};

struct RoomRow {
  std::string scope;
  std::string room_name;
  std::string device_role;
};

struct State {
  Options opt;
  std::vector<std::string> profiles;
  std::vector<FleetRow> fleet;
  std::vector<RoomRow> rooms;
  std::vector<StorePkg> store_rows;
  std::vector<std::string> installed;
  std::string status = "Hub dashboard — mint / list enroll (ADR-011)";
  std::string store_status = "Store — catalog via ipcd";
  std::string update_status = "Updates — via updated broker";
  std::string update_slot = "-";
  std::string update_state = "-";
  int selected = 0;
  int selected_fleet = 0;
  int selected_room = 0;
  int selected_store = 0;
  int selected_installed = 0;
  int preset_idx = 0;
  int qr_size = 0;
  std::vector<uint8_t> qr_modules;
  EnrollFocus enroll_focus = EnrollFocus::Profiles;
  DashNav nav = DashNav::Home;
  LinkState ipcd_link = LinkState::Unknown;
  LinkState netd_link = LinkState::Unknown;
  LinkState stored_link = LinkState::Unknown;
  LinkState updated_link = LinkState::Unknown;
  std::chrono::steady_clock::time_point brokers_at{};
  int hover_cell = -1;

  wl_display* display = nullptr;
  wl_registry* registry = nullptr;
  wl_compositor* compositor = nullptr;
  wl_shm* shm = nullptr;
  xdg_wm_base* wm_base = nullptr;
  wl_surface* surface = nullptr;
  xdg_surface* xdg_surf = nullptr;
  xdg_toplevel* toplevel = nullptr;
  wl_seat* seat = nullptr;
  wl_pointer* pointer = nullptr;
  wl_buffer* buffer = nullptr;
  void* pixels = nullptr;
  size_t buf_size = 0;
  int width = kW;
  int height = kH;
  bool running = true;
  bool configured = false;
  bool dirty = true;
  double px = 0;
  double py = 0;
};

bool Hit(double x, double y, int rx, int ry, int rw, int rh) {
  return x >= rx && x < rx + rw && y >= ry && y < ry + rh;
}

bool SafeToken(std::string_view s) {
  if (s.empty() || s.size() > 128 || s.find("..") != std::string_view::npos) {
    return false;
  }
  for (unsigned char c : s) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                    c == '.' || c == '_' || c == '-' || c == '+';
    if (!ok)
      return false;
  }
  return true;
}

bool PlnaDirName(std::string_view name) {
  if (name.size() < 6 || name.size() > 300 || !name.ends_with(".plna")) {
    return false;
  }
  if (name.find("..") != std::string_view::npos)
    return false;
  for (unsigned char c : name) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                    c == '.' || c == '_' || c == '-' || c == '+';
    if (!ok)
      return false;
  }
  return true;
}

std::string AsDenied(std::string err) {
  if (err.empty())
    return "DENIED: store call failed";
  if (err.find("DENIED") != std::string::npos)
    return err;
  return "DENIED: " + err;
}

std::string Clip(std::string s, std::size_t n) {
  if (s.size() > n)
    s.resize(n);
  return s;
}

// Absolute path, no ".", no "..", no symlink component. Final node is a directory.
bool WalkNoSymlink(const fs::path& absolute, std::string* why) {
  if (!absolute.is_absolute()) {
    if (why)
      *why = "DENIED: path escape";
    return false;
  }
  const fs::path normal = absolute.lexically_normal();
  if (normal.string().find("..") != std::string::npos) {
    if (why)
      *why = "DENIED: path escape";
    return false;
  }
  fs::path acc;
  bool saw_root = false;
  for (const fs::path& part : normal) {
    const std::string s = part.generic_string();
    if (s == "/") {
      if (saw_root) {
        if (why)
          *why = "DENIED: path escape";
        return false;
      }
      saw_root = true;
      acc = "/";
    } else if (s.empty() || s == "." || s == ".." || s.find('/') != std::string::npos ||
               s.find('\\') != std::string::npos) {
      if (why)
        *why = "DENIED: path escape";
      return false;
    } else {
      if (!saw_root) {
        if (why)
          *why = "DENIED: path escape";
        return false;
      }
      acc /= s;
    }
    std::error_code ec;
    const auto st = fs::symlink_status(acc, ec);
    if (ec || fs::is_symlink(st)) {
      if (why)
        *why = ec ? "DENIED: ingest path" : "DENIED: symlink denied";
      return false;
    }
    if (!fs::is_directory(st)) {
      if (why)
        *why = "DENIED: ingest path";
      return false;
    }
  }
  if (!saw_root) {
    if (why)
      *why = "DENIED: path escape";
    return false;
  }
  std::error_code ec;
  const fs::path canon = fs::canonical(acc, ec);
  if (ec || canon.lexically_normal().string() != acc.lexically_normal().string()) {
    if (why)
      *why = "DENIED: path escape";
    return false;
  }
  return true;
}

fs::path ResolveSysroot(const std::string& root, std::string* why) {
  if (root.empty() || root.size() > 4096 || root.find("..") != std::string::npos ||
      root.find('\\') != std::string::npos) {
    if (why)
      *why = "DENIED: sysroot";
    return {};
  }
  std::error_code ec;
  fs::path abs = fs::absolute(fs::path(root), ec);
  if (ec) {
    if (why)
      *why = "DENIED: sysroot";
    return {};
  }
  abs = abs.lexically_normal();
  if (!abs.is_absolute() || abs.string().find("..") != std::string::npos) {
    if (why)
      *why = "DENIED: sysroot";
    return {};
  }
  std::string walk_why;
  if (!WalkNoSymlink(abs, &walk_why)) {
    if (why) {
      *why = walk_why.find("symlink") != std::string::npos ? "DENIED: symlink denied"
                                                           : "DENIED: sysroot";
    }
    return {};
  }
  return abs;
}

// Absolute directory, direct child of {sysroot}/plna/seed-packages, name ends
// in .plna. ".." and any symlink component are denied before a broker call.
bool IngestPathOk(const std::string& root,
                  const std::string& raw,
                  std::string* clean,
                  std::string* why) {
  if (raw.empty() || raw.size() > 4096 || raw.find('\\') != std::string::npos ||
      raw.find("..") != std::string::npos || raw.find("//") != std::string::npos) {
    if (why)
      *why = "DENIED: ingest path";
    return false;
  }
  const fs::path in(raw);
  if (!in.is_absolute()) {
    if (why)
      *why = "DENIED: ingest path";
    return false;
  }
  for (const fs::path& part : in) {
    if (part.generic_string() == ".") {
      if (why)
        *why = "DENIED: path escape";
      return false;
    }
  }
  const fs::path sys = ResolveSysroot(root, why);
  if (sys.empty())
    return false;
  const fs::path seed = (sys / "plna" / "seed-packages").lexically_normal();
  std::string seed_why;
  if (!WalkNoSymlink(seed, &seed_why)) {
    if (why) {
      *why = seed_why.find("symlink") != std::string::npos ? "DENIED: symlink denied"
                                                           : "DENIED: seed-packages";
    }
    return false;
  }
  const fs::path lexical = in.lexically_normal();
  const std::string name = lexical.filename().string();
  if (!PlnaDirName(name)) {
    if (why)
      *why = "DENIED: ingest path";
    return false;
  }
  if (lexical.parent_path().lexically_normal().string() != seed.string()) {
    if (why)
      *why = "DENIED: path escape";
    return false;
  }
  std::string path_why;
  if (!WalkNoSymlink(lexical, &path_why)) {
    if (why)
      *why = path_why.empty() ? "DENIED: ingest path" : path_why;
    return false;
  }
  if (clean)
    *clean = lexical.string();
  return true;
}

bool FirstSeedPlna(const std::string& root, std::string* clean, std::string* why) {
  const fs::path sys = ResolveSysroot(root, why);
  if (sys.empty())
    return false;
  const fs::path seed = (sys / "plna" / "seed-packages").lexically_normal();
  std::string seed_why;
  if (!WalkNoSymlink(seed, &seed_why)) {
    if (why) {
      *why = seed_why.find("symlink") != std::string::npos ? "DENIED: symlink denied"
                                                           : "DENIED: seed-packages";
    }
    return false;
  }
  std::error_code ec;
  fs::directory_iterator it(seed, ec), end;
  if (ec) {
    if (why)
      *why = "DENIED: seed-packages";
    return false;
  }
  std::vector<std::string> names;
  while (it != end) {
    std::error_code sec;
    const auto st = it->symlink_status(sec);
    if (!sec && !fs::is_symlink(st) && fs::is_directory(st)) {
      const std::string name = it->path().filename().string();
      if (PlnaDirName(name))
        names.push_back(name);
    }
    it.increment(ec);
    if (ec) {
      if (why)
        *why = "DENIED: seed-packages";
      return false;
    }
  }
  std::sort(names.begin(), names.end());
  for (const auto& name : names) {
    std::string one;
    std::string one_why;
    if (IngestPathOk(root, (seed / name).string(), &one, &one_why)) {
      if (clean)
        *clean = std::move(one);
      return true;
    }
  }
  if (why)
    *why = "DENIED: no seed package";
  return false;
}

struct CatalogOutcome {
  bool ok = false;
  std::string status;
  std::vector<StorePkg> rows;
};

struct CallOutcome {
  bool ok = false;
  std::string status;
  nlohmann::json body = nlohmann::json::object();
};

auto BrokerCall(const Options& opt,
                const char* service,
                const char* method,
                const char* perm,
                const nlohmann::json& body) {
  plna::sdk::Client client(opt.root, opt.token);
  return client.Call(service, method, perm, body);
}

CatalogOutcome DoCatalog(const Options& opt) {
  CatalogOutcome out;
  if (opt.token.empty()) {
    out.status = "DENIED: missing capability token";
    return out;
  }
  const auto res = BrokerCall(opt, kStored, "catalog_list", kStoreRead, nlohmann::json::object());
  if (!res.ok) {
    out.status = AsDenied(res.error);
    return out;
  }
  try {
    if (!res.body.is_object() || !res.body.contains("packages") ||
        !res.body["packages"].is_array()) {
      out.status = "DENIED: catalog";
      return out;
    }
    const auto& arr = res.body["packages"];
    if (arr.size() > kMaxCatalog) {
      out.status = "DENIED: catalog";
      return out;
    }
    for (const auto& p : arr) {
      if (!p.is_object() || !p.contains("id") || !p["id"].is_string() || !p.contains("version") ||
          !p["version"].is_string() || !p.contains("publisher") || !p["publisher"].is_string()) {
        out.rows.clear();
        out.status = "DENIED: catalog entry";
        return out;
      }
      StorePkg row;
      row.id = p["id"].get<std::string>();
      row.version = p["version"].get<std::string>();
      row.publisher = p["publisher"].get<std::string>();
      if (!SafeToken(row.id) || !SafeToken(row.version) || !SafeToken(row.publisher)) {
        out.rows.clear();
        out.status = "DENIED: catalog entry";
        return out;
      }
      out.rows.push_back(std::move(row));
    }
  } catch (const std::exception&) {
    out.rows.clear();
    out.status = "DENIED: catalog";
    return out;
  }
  out.ok = true;
  out.status = "catalog " + std::to_string(out.rows.size());
  return out;
}

CallOutcome DoInstall(const Options& opt, const std::string& id, const std::string& ver) {
  CallOutcome out;
  if (!SafeToken(id) || !SafeToken(ver)) {
    out.status = "DENIED: package id/version";
    return out;
  }
  if (opt.token.empty()) {
    out.status = "DENIED: missing capability token";
    return out;
  }
  nlohmann::json body = nlohmann::json::object();
  body["id"] = id;
  body["version"] = ver;
  const auto res = BrokerCall(opt, kStored, "install", kStoreWrite, body);
  if (!res.ok || !res.body.is_object()) {
    out.status = AsDenied(res.ok ? std::string("install") : res.error);
    return out;
  }
  out.ok = true;
  out.body = res.body;
  out.status = "installed " + id + " " + ver;
  return out;
}

CallOutcome DoIngest(const Options& opt, const std::string& raw) {
  CallOutcome out;
  std::string clean;
  std::string why;
  if (!IngestPathOk(opt.root, raw, &clean, &why)) {
    out.status = why.empty() ? "DENIED: ingest path" : why;
    return out;
  }
  if (opt.token.empty()) {
    out.status = "DENIED: missing capability token";
    return out;
  }
  nlohmann::json body = nlohmann::json::object();
  body["path"] = clean;
  const auto res = BrokerCall(opt, kStored, "ingest_local", kStoreWrite, body);
  if (!res.ok || !res.body.is_object()) {
    out.status = AsDenied(res.ok ? std::string("ingest") : res.error);
    return out;
  }
  out.ok = true;
  out.body = res.body;
  out.status = "ingested " + fs::path(clean).filename().string();
  return out;
}

void ApplyCatalog(State& st, CatalogOutcome cat) {
  if (!cat.ok) {
    st.store_rows.clear();
    st.selected_store = 0;
    st.store_status = cat.status;
    return;
  }
  st.store_rows = std::move(cat.rows);
  if (st.selected_store >= static_cast<int>(st.store_rows.size())) {
    st.selected_store = 0;
  }
  st.store_status = cat.status;
}

bool PackageIdOk(std::string_view name) {
  if (name.size() < 3 || name.size() > 128)
    return false;
  if (name.find("..") != std::string_view::npos)
    return false;
  for (unsigned char c : name) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                    c == '.' || c == '_' || c == '-';
    if (!ok)
      return false;
  }
  return true;
}

// Installed apps = directories under {sysroot}/data/apps (Landlock cells). No
// symlinks. Missing cell → empty list (fresh hub), not DENIED.
void RefreshInstalled(State& st) {
  st.installed.clear();
  st.selected_installed = 0;
  std::string why;
  const fs::path sys = ResolveSysroot(st.opt.root, &why);
  if (sys.empty()) {
    // Headless / unset root: leave empty without poisoning catalog status.
    return;
  }
  const fs::path apps = (sys / "data" / "apps").lexically_normal();
  std::error_code ec;
  const auto root_st = fs::symlink_status(apps, ec);
  if (ec || !fs::is_directory(root_st) || fs::is_symlink(root_st))
    return;
  for (fs::directory_iterator it(apps, ec), end; it != end; it.increment(ec)) {
    if (ec) {
      st.installed.clear();
      return;
    }
    std::error_code sec;
    const auto stt = it->symlink_status(sec);
    if (sec || fs::is_symlink(stt) || !fs::is_directory(stt))
      continue;
    const std::string name = it->path().filename().string();
    if (PackageIdOk(name))
      st.installed.push_back(name);
  }
  std::sort(st.installed.begin(), st.installed.end());
}

int NavY(int index) {
  return kNavY0 + index * (kNavH + kNavGap);
}

const char* LinkLabel(LinkState s) {
  switch (s) {
    case LinkState::Online:
      return "Online";
    case LinkState::Offline:
      return "Offline";
    case LinkState::Unknown:
      break;
  }
  return "—";
}

bool TransportDown(std::string_view err) {
  return err.find("connect failed") != std::string_view::npos ||
         err.find("write request failed") != std::string_view::npos ||
         err.find("read response failed") != std::string_view::npos;
}

bool BackendDown(std::string_view err) {
  return err.find("backend unavailable") != std::string_view::npos ||
         err.find("backend write failed") != std::string_view::npos ||
         err.find("backend read failed") != std::string_view::npos;
}

LinkState ClassifyBroker(const plna::sdk::Result& r) {
  if (r.ok)
    return LinkState::Online;
  if (TransportDown(r.error) || BackendDown(r.error))
    return LinkState::Offline;
  return LinkState::Unknown;  // DENIED / missing token — fail closed, not green
}

LinkState ProbeIpcd(const std::string& root) {
  const std::string path = plna::ipc::DefaultIpcdSocket(root);
  const int fd = plna::ipc::ConnectUnix(path);
  if (fd < 0)
    return LinkState::Offline;
  plna::ipc::CloseFd(fd);
  return LinkState::Online;
}

void RefreshBrokers(State& st) {
  st.brokers_at = std::chrono::steady_clock::now();
  st.ipcd_link = ProbeIpcd(st.opt.root);
  if (st.ipcd_link == LinkState::Offline) {
    st.netd_link = LinkState::Offline;
    st.stored_link = LinkState::Offline;
    st.updated_link = LinkState::Offline;
    st.update_slot = "-";
    st.update_state = "ipcd offline";
    return;
  }
  if (st.opt.token.empty()) {
    st.netd_link = LinkState::Unknown;
    st.stored_link = LinkState::Unknown;
    st.updated_link = LinkState::Unknown;
    st.update_status = "DENIED: missing capability token";
    return;
  }
  const auto stored = BrokerCall(st.opt, kStored, "status", kStoreRead, nlohmann::json::object());
  st.stored_link = ClassifyBroker(stored);
  const auto netd = BrokerCall(st.opt, kNetd, "status", kNetwork, nlohmann::json::object());
  st.netd_link = ClassifyBroker(netd);
  const auto upd = BrokerCall(st.opt, kUpdated, "status", kSysUpdate, nlohmann::json::object());
  st.updated_link = ClassifyBroker(upd);
  if (upd.ok && upd.body.is_object()) {
    st.update_slot = upd.body.value("active_slot", std::string("-"));
    st.update_state = upd.body.value("state", std::string("-"));
    st.update_status = "OTA slot " + st.update_slot + " · " + st.update_state;
  } else if (!upd.ok) {
    st.update_slot = "-";
    st.update_state = "-";
    st.update_status = AsDenied(upd.error);
  }
}

void RefreshBrokersIfDue(State& st, bool force = false) {
  using clock = std::chrono::steady_clock;
  if (!force && st.brokers_at.time_since_epoch().count() != 0 &&
      clock::now() - st.brokers_at < std::chrono::seconds(2)) {
    return;
  }
  const auto prev_ipcd = st.ipcd_link;
  const auto prev_netd = st.netd_link;
  const auto prev_stored = st.stored_link;
  const auto prev_updated = st.updated_link;
  RefreshBrokers(st);
  if (st.ipcd_link != prev_ipcd || st.netd_link != prev_netd || st.stored_link != prev_stored ||
      st.updated_link != prev_updated || st.nav == DashNav::Home) {
    st.dirty = true;
  }
}

void RefreshList(State& st) {
  st.profiles.clear();
  std::error_code ec;
  if (!fs::is_directory(st.opt.enrolls_dir, ec)) {
    fs::create_directories(st.opt.enrolls_dir, ec);
  }
  for (const auto& e : fs::directory_iterator(st.opt.enrolls_dir, ec)) {
    if (!e.is_regular_file())
      continue;
    if (e.path().extension() == ".json")
      st.profiles.push_back(e.path().filename().string());
  }
  std::sort(st.profiles.begin(), st.profiles.end());
  if (st.selected >= static_cast<int>(st.profiles.size()))
    st.selected = 0;
}

bool PubHex64Ok(std::string_view hex) {
  if (hex.size() != 64)
    return false;
  for (unsigned char c : hex) {
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
      return false;
  }
  return true;
}

std::string PubShort(std::string_view hex) {
  if (hex.size() < 12)
    return std::string(hex);
  return std::string(hex.substr(0, 8)) + "…" + std::string(hex.substr(hex.size() - 4));
}

void RefreshFleet(State& st) {
  st.fleet.clear();
  std::unordered_set<std::string> revoked;
  {
    const auto res =
        BrokerCall(st.opt, kSecurityd, "enroll.revoke_list", kEnrollMint, nlohmann::json::object());
    if (res.ok) {
      const auto& doc = res.body.contains("revoke") ? res.body["revoke"] : res.body;
      for (const auto& e : doc.value("revoked", nlohmann::json::array())) {
        if (!e.is_object())
          continue;
        const auto pub = e.value("device_pub", "");
        if (PubHex64Ok(pub))
          revoked.insert(pub);
      }
    }
  }
  fs::path binds = fs::path(st.opt.root) / "data" / "hub" / "device_bindings.json";
  std::error_code ec;
  if (!fs::is_regular_file(binds, ec) || fs::is_symlink(binds, ec)) {
    if (st.selected_fleet >= static_cast<int>(st.fleet.size()))
      st.selected_fleet = 0;
    return;
  }
  std::ifstream in(binds);
  if (!in)
    return;
  nlohmann::json doc;
  try {
    doc = nlohmann::json::parse(in);
  } catch (...) {
    st.status = "DENIED: bindings corrupt";
    return;
  }
  const auto by = doc.value("by_scope", nlohmann::json::object());
  if (!by.is_object())
    return;
  for (auto it = by.begin(); it != by.end(); ++it) {
    if (!it.value().is_object())
      continue;
    FleetRow row;
    row.scope = it.key();
    if (row.scope.empty() || row.scope.find("..") != std::string::npos ||
        row.scope.find('/') != std::string::npos)
      continue;
    row.device_pub_hex = it.value().value("device_pub", "");
    if (!PubHex64Ok(row.device_pub_hex))
      continue;
    row.bound_at = it.value().value("bound_at", static_cast<std::int64_t>(0));
    row.revoked = revoked.count(row.device_pub_hex) != 0;
    st.fleet.push_back(std::move(row));
  }
  std::sort(st.fleet.begin(), st.fleet.end(), [](const FleetRow& a, const FleetRow& b) {
    return a.scope < b.scope;
  });
  if (st.selected_fleet >= static_cast<int>(st.fleet.size()))
    st.selected_fleet = 0;
}

bool RevokeSelected(State& st) {
  if (st.opt.token.empty()) {
    st.status = "DENIED: missing capability token";
    return false;
  }
  if (st.selected_fleet < 0 || st.selected_fleet >= static_cast<int>(st.fleet.size())) {
    st.status = "DENIED: no device selected";
    return false;
  }
  const auto& row = st.fleet[static_cast<size_t>(st.selected_fleet)];
  if (!PubHex64Ok(row.device_pub_hex)) {
    st.status = "DENIED: device_pub";
    return false;
  }
  if (row.revoked) {
    st.status = "already revoked " + row.scope;
    return true;
  }
  nlohmann::json body = {
      {"device_pub", row.device_pub_hex}, {"scope", row.scope}, {"reason", "operator"}};
  const auto res = BrokerCall(st.opt, kSecurityd, "enroll.revoke", kEnrollMint, body);
  if (!res.ok) {
    st.status = res.error.empty() ? "DENIED: enroll.revoke" : res.error;
    return false;
  }
  st.status = res.body.value("already", false)
                  ? ("already " + row.scope)
                  : ("revoked " + row.scope + " " + PubShort(row.device_pub_hex));
  RefreshFleet(st);
  return true;
}

std::string ResolveHubLanIpv4(const Options& opt) {
  const auto res = BrokerCall(opt, kNetd, "ifaces", kNetwork, nlohmann::json::object());
  if (!res.ok)
    return {};
  for (const auto& iface : res.body.value("ifaces", nlohmann::json::array())) {
    if (!iface.is_object())
      continue;
    const auto name = iface.value("name", "");
    const auto type = iface.value("type", "");
    if (name == "lo" || type == "loopback")
      continue;
    for (const auto& ip : iface.value("ipv4", nlohmann::json::array())) {
      if (!ip.is_string())
        continue;
      const auto s = ip.get<std::string>();
      if (s.rfind("127.", 0) == 0 || s.rfind("169.254.", 0) == 0)
        continue;
      return s;
    }
  }
  return {};
}

void EnsureHubEndpoint(Options* opt) {
  if (!opt)
    return;
  if (opt->hub_port <= 0 || opt->hub_port > 65535)
    opt->hub_port = 8743;
  if (!opt->hub_ipv4.empty())
    return;
  opt->hub_ipv4 = ResolveHubLanIpv4(*opt);
  if (opt->hub_ipv4.empty())
    opt->hub_ipv4 = "127.0.0.1";
}

void ApplyEnrollPreset(State& st) {
  const auto& p = kPresets[st.preset_idx % kPresetCount];
  st.opt.role = p.role;
  st.opt.scope = p.scope;
  st.opt.name = p.name;
  st.status = std::string("preset: ") + p.label;
}

void ApplyRoomSelection(State& st) {
  if (st.selected_room < 0 || st.selected_room >= static_cast<int>(st.rooms.size()))
    return;
  const auto& row = st.rooms[static_cast<size_t>(st.selected_room)];
  st.opt.scope = row.scope;
  st.opt.name = row.room_name;
  st.opt.role = row.device_role;
  st.status = "room " + row.scope;
}

void RefreshRooms(State& st) {
  st.rooms.clear();
  if (st.opt.token.empty()) {
    st.status = "DENIED: missing capability token";
    return;
  }
  const auto res =
      BrokerCall(st.opt, kSecurityd, "enroll.rooms_list", kEnrollMint, nlohmann::json::object());
  if (!res.ok) {
    st.status = res.error.empty() ? "DENIED: rooms_list" : res.error;
    return;
  }
  const auto arr = res.body.value("rooms", nlohmann::json::array());
  if (!arr.is_array()) {
    st.status = "DENIED: rooms payload";
    return;
  }
  for (const auto& j : arr) {
    if (!j.is_object())
      continue;
    RoomRow row;
    row.scope = j.value("scope", "");
    row.room_name = j.value("room_name", "");
    row.device_role = j.value("device_role", "");
    if (row.scope.empty() || row.scope.find("..") != std::string::npos ||
        row.scope.find('/') != std::string::npos)
      continue;
    st.rooms.push_back(std::move(row));
  }
  if (st.selected_room >= static_cast<int>(st.rooms.size()))
    st.selected_room = st.rooms.empty() ? 0 : static_cast<int>(st.rooms.size()) - 1;
  st.status = "rooms " + std::to_string(st.rooms.size());
}

bool UpsertRoomFromPreset(State& st) {
  ApplyEnrollPreset(st);
  if (st.opt.token.empty()) {
    st.status = "DENIED: missing capability token";
    return false;
  }
  nlohmann::json body = {{"scope", st.opt.scope},
                         {"name", st.opt.name},
                         {"role", st.opt.role}};
  const auto res = BrokerCall(st.opt, kSecurityd, "enroll.room_upsert", kEnrollMint, body);
  if (!res.ok) {
    st.status = res.error.empty() ? "DENIED: room_upsert" : res.error;
    return false;
  }
  RefreshRooms(st);
  for (size_t i = 0; i < st.rooms.size(); ++i) {
    if (st.rooms[i].scope == st.opt.scope) {
      st.selected_room = static_cast<int>(i);
      break;
    }
  }
  st.status = "saved room " + st.opt.scope;
  return true;
}

bool DeleteSelectedRoom(State& st) {
  if (st.selected_room < 0 || st.selected_room >= static_cast<int>(st.rooms.size())) {
    st.status = "DENIED: no room selected";
    return false;
  }
  if (st.opt.token.empty()) {
    st.status = "DENIED: missing capability token";
    return false;
  }
  const auto scope = st.rooms[static_cast<size_t>(st.selected_room)].scope;
  const auto res =
      BrokerCall(st.opt, kSecurityd, "enroll.room_delete", kEnrollMint, {{"scope", scope}});
  if (!res.ok) {
    st.status = res.error.empty() ? "DENIED: room_delete" : res.error;
    return false;
  }
  RefreshRooms(st);
  st.status = "deleted room " + scope + " (catalog only)";
  return true;
}

void ClearQr(State& st) {
  st.qr_size = 0;
  st.qr_modules.clear();
}

bool SafeEnrollProfilePath(const State& st, fs::path* out) {
  if (!out || st.selected < 0 || st.selected >= static_cast<int>(st.profiles.size()))
    return false;
  const std::string& name = st.profiles[static_cast<size_t>(st.selected)];
  if (name.empty() || name.size() > 255 || name == "." || name == ".." ||
      name.find('/') != std::string::npos || name.find('\\') != std::string::npos ||
      name.find("..") != std::string::npos) {
    return false;
  }
  for (unsigned char c : name) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                    c == '.' || c == '_' || c == '-';
    if (!ok)
      return false;
  }
  fs::path base = st.opt.enrolls_dir;
  if (!st.opt.root.empty() && !base.is_absolute())
    base = fs::path(st.opt.root) / "data" / "hub" / "enrolls";
  std::error_code ec;
  if (!base.is_absolute()) {
    base = fs::absolute(base, ec);
    if (ec)
      return false;
  }
  base = base.lexically_normal();
  const fs::path cand = (base / name).lexically_normal();
  const std::string base_s = base.string();
  const std::string cand_s = cand.string();
  if (cand_s.size() <= base_s.size() || cand_s.compare(0, base_s.size(), base_s) != 0 ||
      cand_s[base_s.size()] != '/') {
    return false;
  }
  *out = cand;
  return true;
}

bool LoadSelectedQr(State& st) {
  ClearQr(st);
  fs::path path;
  if (!SafeEnrollProfilePath(st, &path)) {
    st.status = "DENIED: bad enroll path";
    return false;
  }
  std::ifstream in(path);
  if (!in) {
    st.status = "DENIED: cannot read enroll profile";
    return false;
  }
  nlohmann::json profile;
  try {
    profile = nlohmann::json::parse(in);
  } catch (...) {
    st.status = "DENIED: bad enroll JSON";
    return false;
  }
  const std::string payload = plna::catalog::EnrollQrPayload(profile);
  if (payload.empty() || payload.size() > 1200) {
    st.status = "DENIED: enroll QR payload too large";
    return false;
  }
  try {
    const auto qr = qrcodegen::QrCode::encodeText(payload.c_str(), qrcodegen::QrCode::Ecc::MEDIUM);
    st.qr_size = qr.getSize();
    st.qr_modules.assign(static_cast<size_t>(st.qr_size * st.qr_size), 0);
    for (int y = 0; y < st.qr_size; ++y) {
      for (int x = 0; x < st.qr_size; ++x) {
        if (qr.getModule(x, y))
          st.qr_modules[static_cast<size_t>(y * st.qr_size + x)] = 1;
      }
    }
    st.status = "QR ready: " + st.profiles[static_cast<size_t>(st.selected)];
    return true;
  } catch (...) {
    ClearQr(st);
    st.status = "DENIED: QR encode failed";
    return false;
  }
}

bool MintProfile(State& st) {
  if (st.opt.token.empty()) {
    st.status = "DENIED: missing capability token";
    return false;
  }
  if (st.opt.scope.find('/') != std::string::npos || st.opt.scope.find("..") != std::string::npos ||
      st.opt.role.find('/') != std::string::npos || st.opt.role.find("..") != std::string::npos) {
    st.status = "DENIED: bad scope/role";
    return false;
  }
  EnsureHubEndpoint(&st.opt);
  int ttl = st.opt.ttl_sec;
  if (ttl <= 0)
    ttl = 300;
  if (ttl > 900) {
    st.status = "DENIED: ttl_sec exceeds max";
    return false;
  }
  nlohmann::json body = {{"role", st.opt.role},
                         {"site", st.opt.site},
                         {"scope", st.opt.scope},
                         {"name", st.opt.name},
                         {"ttl_sec", ttl},
                         {"hub_id", st.opt.hub_id},
                         {"hub_ipv4", st.opt.hub_ipv4},
                         {"hub_port", st.opt.hub_port}};
  const auto res = BrokerCall(st.opt, kSecurityd, "enroll.mint", kEnrollMint, body);
  if (!res.ok) {
    st.status = res.error.empty() ? "DENIED: enroll.mint" : res.error;
    return false;
  }
  const auto path = res.body.value("path", "");
  const auto leaf = path.empty() ? std::string("enroll") : fs::path(path).filename().string();
  st.status = "minted " + leaf + " (ipcd/securityd)";
  // Prefer listing under sysroot enrolls (securityd write) when root is set.
  if (!st.opt.root.empty()) {
    st.opt.enrolls_dir = (fs::path(st.opt.root) / "data" / "hub" / "enrolls").string();
  }
  RefreshList(st);
  if (!st.profiles.empty()) {
    st.selected = 0;
    (void)LoadSelectedQr(st);
  }
  return true;
}

bool MintFromSelectedRoom(State& st) {
  if (st.selected_room < 0 || st.selected_room >= static_cast<int>(st.rooms.size())) {
    st.status = "DENIED: no room selected";
    return false;
  }
  ApplyRoomSelection(st);
  return MintProfile(st);
}

void RoundedRect(cairo_t* cr, double x, double y, double w, double h, double r) {
  if (r <= 0) {
    cairo_rectangle(cr, x, y, w, h);
    return;
  }
  cairo_new_sub_path(cr);
  cairo_arc(cr, x + w - r, y + r, r, -1.57079632679, 0);
  cairo_arc(cr, x + w - r, y + h - r, r, 0, 1.57079632679);
  cairo_arc(cr, x + r, y + h - r, r, 1.57079632679, 3.14159265359);
  cairo_arc(cr, x + r, y + r, r, 3.14159265359, 4.71238898038);
  cairo_close_path(cr);
}

void DrawButton(cairo_t* cr, int x, int y, int w, int h, const char* label, bool active) {
  RoundedRect(cr, x, y, w, h, 8);
  cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, active ? 0.42 : 0.18);
  cairo_fill(cr);
  cairo_set_source_rgb(cr, 0.90, 0.98, 0.90);
  cairo_set_font_size(cr, 14);
  cairo_move_to(cr, x + 14, y + h * 0.65);
  cairo_show_text(cr, label);
}

void DrawNavItem(cairo_t* cr, int index, const char* label, bool active) {
  const int y = NavY(index);
  if (active) {
    RoundedRect(cr, 12, y, kSideW - 24, kNavH, 10);
    cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, 0.18);
    cairo_fill(cr);
    cairo_set_source_rgb(cr, 0.85, 1.0, 0.85);
  } else {
    cairo_set_source_rgb(cr, 0.55, 0.60, 0.58);
  }
  cairo_set_font_size(cr, 14);
  cairo_move_to(cr, 28, y + 24);
  cairo_show_text(cr, label);
}

void DrawPackageCard(cairo_t* cr,
                     int x,
                     int y,
                     int w,
                     int h,
                     const char* title,
                     const char* sub,
                     bool selected,
                     double tint_r,
                     double tint_g,
                     double tint_b) {
  RoundedRect(cr, x, y, w, h, 12);
  cairo_set_source_rgb(cr, tint_r, tint_g, tint_b);
  cairo_fill(cr);
  if (selected) {
    RoundedRect(cr, x, y, w, h, 12);
    cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, 0.65);
    cairo_set_line_width(cr, 2.0);
    cairo_stroke(cr);
  }
  cairo_set_source_rgb(cr, 0.90, 0.95, 0.90);
  cairo_set_font_size(cr, 15);
  cairo_move_to(cr, x + 16, y + 28);
  cairo_show_text(cr, title);
  cairo_set_source_rgb(cr, 0.55, 0.62, 0.58);
  cairo_set_font_size(cr, 12);
  cairo_move_to(cr, x + 16, y + 50);
  cairo_show_text(cr, sub);
}

enum class HubCell {
  Apps = 0,
  Catalog,
  Updates,
  Settings,
  Brokers,
  Seeds,
};

void HubCellRect(int index, int* x, int* y, int* w, int* h) {
  const int col = index % kHubCols;
  const int row = index / kHubCols;
  *x = kContentX + col * (kHubCellW + kHubGap);
  *y = kHubGridY + row * (kHubCellH + kHubGap);
  *w = kHubCellW;
  *h = kHubCellH;
}

void DrawMustardFolder(cairo_t* cr, double cx, double cy, double s) {
  // Flat mustard folder (ref accent on dark Hub).
  const double w = s * 1.15;
  const double h = s * 0.85;
  const double x = cx - w / 2.0;
  const double y = cy - h / 2.0 + 4;
  RoundedRect(cr, x, y - 6, w * 0.42, 10, 3);
  cairo_set_source_rgb(cr, 0.82, 0.62, 0.18);
  cairo_fill(cr);
  RoundedRect(cr, x, y, w, h, 8);
  cairo_set_source_rgb(cr, 0.91, 0.72, 0.29);
  cairo_fill(cr);
}

void DrawHubGlyph(cairo_t* cr, HubCell cell, double cx, double cy) {
  cairo_set_source_rgb(cr, 0.12, 0.10, 0.06);
  cairo_set_line_width(cr, 2.2);
  switch (cell) {
    case HubCell::Apps:
      for (int r = 0; r < 2; ++r) {
        for (int c = 0; c < 2; ++c) {
          RoundedRect(cr, cx - 12 + c * 14.0, cy - 8 + r * 14.0, 10, 10, 2);
          cairo_fill(cr);
        }
      }
      break;
    case HubCell::Catalog:
      for (int i = 0; i < 3; ++i) {
        cairo_move_to(cr, cx - 14, cy - 8 + i * 9.0);
        cairo_line_to(cr, cx + 14, cy - 8 + i * 9.0);
        cairo_stroke(cr);
      }
      break;
    case HubCell::Updates:
      cairo_arc(cr, cx, cy, 12, 0.4, 5.2);
      cairo_stroke(cr);
      cairo_move_to(cr, cx + 10, cy - 10);
      cairo_line_to(cr, cx + 14, cy - 2);
      cairo_line_to(cr, cx + 4, cy - 4);
      cairo_close_path(cr);
      cairo_fill(cr);
      break;
    case HubCell::Settings:
      // Gear-ish: circle + notches.
      cairo_arc(cr, cx, cy, 10, 0, 6.28318530718);
      cairo_stroke(cr);
      cairo_arc(cr, cx, cy, 4, 0, 6.28318530718);
      cairo_fill(cr);
      break;
    case HubCell::Brokers:
      cairo_arc(cr, cx - 10, cy, 5, 0, 6.28318530718);
      cairo_fill(cr);
      cairo_arc(cr, cx + 10, cy, 5, 0, 6.28318530718);
      cairo_fill(cr);
      cairo_move_to(cr, cx - 5, cy);
      cairo_line_to(cr, cx + 5, cy);
      cairo_stroke(cr);
      break;
    case HubCell::Seeds:
      cairo_move_to(cr, cx, cy - 12);
      cairo_line_to(cr, cx + 12, cy);
      cairo_line_to(cr, cx, cy + 12);
      cairo_line_to(cr, cx - 12, cy);
      cairo_close_path(cr);
      cairo_fill(cr);
      break;
  }
}

void BrokersRefreshRect(int* x, int* y, int* w, int* h) {
  int cx = 0, cy = 0, cw = 0, ch = 0;
  HubCellRect(static_cast<int>(HubCell::Brokers), &cx, &cy, &cw, &ch);
  *w = 28;
  *h = 28;
  *x = cx + cw - *w - 10;
  *y = cy + 10;
}

void DrawRefreshIcon(cairo_t* cr, int x, int y, int w, int h, bool hot) {
  RoundedRect(cr, x, y, w, h, 8);
  if (hot) {
    cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, 0.28);
  } else {
    cairo_set_source_rgba(cr, 0.91, 0.72, 0.29, 0.16);
  }
  cairo_fill(cr);
  const double cx = x + w / 2.0;
  const double cy = y + h / 2.0;
  cairo_set_source_rgb(cr, hot ? 0.85 : 0.91, hot ? 1.0 : 0.78, hot ? 0.85 : 0.35);
  cairo_set_line_width(cr, 2.0);
  cairo_arc(cr, cx, cy, 7, 0.55, 5.4);
  cairo_stroke(cr);
  cairo_move_to(cr, cx + 6, cy - 7);
  cairo_line_to(cr, cx + 9, cy - 1);
  cairo_line_to(cr, cx + 2, cy - 3);
  cairo_close_path(cr);
  cairo_fill(cr);
}

void DrawHubCell(cairo_t* cr, int index, const char* title, const char* sub, bool hovered) {
  int x = 0, y = 0, w = 0, h = 0;
  HubCellRect(index, &x, &y, &w, &h);
  RoundedRect(cr, x, y, w, h, 14);
  if (hovered) {
    cairo_set_source_rgb(cr, 0.09, 0.12, 0.10);
  } else {
    cairo_set_source_rgb(cr, 0.06, 0.08, 0.11);
  }
  cairo_fill(cr);
  RoundedRect(cr, x, y, w, h, 14);
  if (hovered) {
    cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, 0.75);
    cairo_set_line_width(cr, 2.0);
  } else {
    cairo_set_source_rgba(cr, 0.91, 0.72, 0.29, 0.22);
    cairo_set_line_width(cr, 1.2);
  }
  cairo_stroke(cr);
  if (hovered) {
    RoundedRect(cr, x + 1, y + 1, w - 2, h - 2, 13);
    cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, 0.08);
    cairo_fill(cr);
  }

  const double icx = x + w / 2.0;
  const double icy = y + 58;
  DrawMustardFolder(cr, icx, icy, 52);
  DrawHubGlyph(cr, static_cast<HubCell>(index), icx, icy + 2);

  if (static_cast<HubCell>(index) == HubCell::Brokers) {
    int rx = 0, ry = 0, rw = 0, rh = 0;
    BrokersRefreshRect(&rx, &ry, &rw, &rh);
    DrawRefreshIcon(cr, rx, ry, rw, rh, hovered);
  }

  cairo_set_source_rgb(cr, 0.92, 0.95, 0.90);
  cairo_set_font_size(cr, 15);
  cairo_text_extents_t te{};
  cairo_text_extents(cr, title, &te);
  cairo_move_to(cr, icx - te.width / 2.0, y + h - 36);
  cairo_show_text(cr, title);

  cairo_set_source_rgb(cr, 0.55, 0.62, 0.58);
  cairo_set_font_size(cr, 11);
  cairo_text_extents(cr, sub, &te);
  cairo_move_to(cr, icx - te.width / 2.0, y + h - 16);
  cairo_show_text(cr, sub);
}

void DrawLinkPill(cairo_t* cr, int* x_right, int y, const char* name, LinkState st) {
  const char* lab = LinkLabel(st);
  const std::string text = std::string(name) + ": " + lab;
  cairo_set_font_size(cr, 11);
  cairo_text_extents_t ext{};
  cairo_text_extents(cr, text.c_str(), &ext);
  const int pad_x = 10;
  const int w = static_cast<int>(ext.width) + pad_x * 2 + 12;
  const int h = 22;
  *x_right -= w;
  RoundedRect(cr, *x_right, y, w, h, 11);
  cairo_set_source_rgb(cr, 0.07, 0.09, 0.12);
  cairo_fill(cr);
  double dr = 0.55, dg = 0.55, db = 0.55;
  if (st == LinkState::Online) {
    dr = 0.22;
    dg = 1.0;
    db = 0.08;
  } else if (st == LinkState::Offline) {
    dr = 1.0;
    dg = 0.28;
    db = 0.22;
  }
  cairo_arc(cr, *x_right + 11, y + h / 2.0, 3.5, 0, 6.28318530718);
  cairo_set_source_rgb(cr, dr, dg, db);
  cairo_fill(cr);
  cairo_set_source_rgb(cr, 0.82, 0.88, 0.84);
  cairo_move_to(cr, *x_right + 18, y + 15);
  cairo_show_text(cr, text.c_str());
  *x_right -= 8;
}

// Cairo content for each DashNav page (Home/Catalog/…). IPC stays in BrokerCall helpers.
void PaintNavPages(cairo_t* cr,
                   State& st,
                   double card_a,
                   double card_b,
                   double card_c,
                   double card_a2,
                   double card_b2,
                   double card_c2) {
  if (st.nav == DashNav::Home) {
    const std::string apps_sub = std::to_string(st.installed.size()) + " on device";
    const std::string cat_sub = std::to_string(st.store_rows.size()) + " signed";
    const std::string upd_sub = std::string("OTA ") + LinkLabel(st.updated_link);
    const std::string set_sub = "F2 Control Plane";
    const std::string brk_sub =
        std::string("ipcd ") + LinkLabel(st.ipcd_link) + " · netd " + LinkLabel(st.netd_link);
    cairo_set_source_rgb(cr, 0.90, 0.95, 0.90);
    cairo_set_font_size(cr, 26);
    cairo_move_to(cr, kContentX, 84);
    cairo_show_text(cr, "Hub");
    cairo_set_source_rgb(cr, 0.55, 0.62, 0.58);
    cairo_set_font_size(cr, 13);
    cairo_move_to(cr, kContentX, 108);
    cairo_show_text(cr, "Site cells only — not a file manager (Security by devopstem)");

    DrawHubCell(cr,
                static_cast<int>(HubCell::Apps),
                "Apps",
                apps_sub.c_str(),
                st.hover_cell == static_cast<int>(HubCell::Apps));
    DrawHubCell(cr,
                static_cast<int>(HubCell::Catalog),
                "Catalog",
                cat_sub.c_str(),
                st.hover_cell == static_cast<int>(HubCell::Catalog));
    DrawHubCell(cr,
                static_cast<int>(HubCell::Updates),
                "Updates",
                upd_sub.c_str(),
                st.hover_cell == static_cast<int>(HubCell::Updates));
    DrawHubCell(cr,
                static_cast<int>(HubCell::Settings),
                "Settings",
                set_sub.c_str(),
                st.hover_cell == static_cast<int>(HubCell::Settings));
    DrawHubCell(cr,
                static_cast<int>(HubCell::Brokers),
                "Brokers",
                brk_sub.c_str(),
                st.hover_cell == static_cast<int>(HubCell::Brokers));
    DrawHubCell(cr,
                static_cast<int>(HubCell::Seeds),
                "Seeds",
                "→ terminals",
                st.hover_cell == static_cast<int>(HubCell::Seeds));

    cairo_set_source_rgb(cr, 0.45, 0.55, 0.48);
    cairo_set_font_size(cr, 12);
    cairo_move_to(cr, kContentX, st.height - 36);
    cairo_show_text(cr, "No /home · no Devices · signed paths only");
  } else if (st.nav == DashNav::Settings) {
    cairo_set_source_rgb(cr, 0.90, 0.95, 0.90);
    cairo_set_font_size(cr, 24);
    cairo_move_to(cr, kContentX, 78);
    cairo_show_text(cr, "System link");
    cairo_set_source_rgb(cr, 0.55, 0.62, 0.58);
    cairo_set_font_size(cr, 13);
    cairo_move_to(cr, kContentX, 102);
    cairo_show_text(cr, "Store is read-only here · Wi‑Fi / PIN / reset live in F2 Settings");

    DrawPackageCard(cr,
                    kContentX,
                    130,
                    400,
                    100,
                    "About",
                    "PLNA Hub · Security by devopstem",
                    false,
                    card_a,
                    card_b,
                    card_c);
    const std::string brk = std::string("ipcd ") + LinkLabel(st.ipcd_link) + " · netd " +
                            LinkLabel(st.netd_link) + " · stored " + LinkLabel(st.stored_link);
    DrawPackageCard(cr,
                    kContentX + 420,
                    130,
                    400,
                    100,
                    "Brokers",
                    brk.c_str(),
                    false,
                    card_a2,
                    card_b2,
                    card_c2);
    const std::string ota =
        std::string("updated ") + LinkLabel(st.updated_link) + " · " + st.update_slot;
    DrawPackageCard(
        cr, kContentX, 250, 400, 100, "OTA status", ota.c_str(), false, card_a, card_b, card_c);
    DrawPackageCard(cr,
                    kContentX + 420,
                    250,
                    400,
                    100,
                    "Open system Settings",
                    "Press F2 — Network, System, Privacy (Owner PIN)",
                    false,
                    card_a2,
                    card_b2,
                    card_c2);
    DrawButton(cr, kBtnX, 56, kBtnW, kBtnH, "Refresh brokers", true);
    cairo_set_source_rgb(cr, 0.50, 0.56, 0.52);
    cairo_set_font_size(cr, 12);
    cairo_move_to(cr, kContentX, 400);
    cairo_show_text(cr, "Network & Owner password: F2 Settings only");
    cairo_move_to(cr, kContentX, 418);
    cairo_show_text(cr,
                    "Lost-Hub key rotate: hub-dashboard --rotate-hub-keys (3 shares on stdin)");
  } else if (st.nav == DashNav::Installed) {
    const std::string count = std::to_string(st.installed.size()) + " apps in data/apps";
    cairo_set_source_rgb(cr, 0.90, 0.95, 0.90);
    cairo_set_font_size(cr, 24);
    cairo_move_to(cr, kContentX, 78);
    cairo_show_text(cr, "Installed");
    cairo_set_source_rgb(cr, 0.55, 0.62, 0.58);
    cairo_set_font_size(cr, 13);
    cairo_move_to(cr, kContentX, 102);
    cairo_show_text(cr, count.c_str());
    DrawButton(cr, kBtnX, 56, kBtnW, kBtnH, "Refresh installed", true);
    if (st.installed.empty()) {
      cairo_set_source_rgb(cr, 0.50, 0.56, 0.52);
      cairo_set_font_size(cr, 14);
      cairo_move_to(cr, kContentX, 160);
      cairo_show_text(cr, "Empty — install from Catalog.");
    }
    for (size_t i = 0; i < st.installed.size() && i < kMaxRows; ++i) {
      const int y = 130 + static_cast<int>(i) * (kCardH + kCardGap);
      const std::string title = Clip(st.installed[i], 52);
      DrawPackageCard(cr,
                      kListX,
                      y,
                      kListW,
                      kCardH,
                      title.c_str(),
                      "local package cell",
                      static_cast<int>(i) == st.selected_installed,
                      card_a,
                      card_b,
                      card_c);
    }
  } else if (st.nav == DashNav::Catalog) {
    cairo_set_source_rgb(cr, 0.90, 0.95, 0.90);
    cairo_set_font_size(cr, 24);
    cairo_move_to(cr, kContentX, 78);
    cairo_show_text(cr, "Catalog");
    cairo_set_source_rgb(cr, 0.55, 0.62, 0.58);
    cairo_set_font_size(cr, 13);
    cairo_move_to(cr, kContentX, 102);
    cairo_show_text(cr, "Signed packages via plna-stored (ipcd)");
    DrawButton(cr, kBtnX, kBtn1, kBtnW, kBtnH, "Refresh", true);
    DrawButton(cr, kBtnX, kBtn2, kBtnW, kBtnH, "Install selected", true);
    DrawButton(cr, kBtnX, kBtn3, kBtnW, kBtnH, "Ingest seed .plna", true);
    cairo_set_source_rgb(cr, 0.45, 0.55, 0.48);
    cairo_set_font_size(cr, 11);
    cairo_move_to(cr, kBtnX, 330);
    cairo_show_text(cr, "STORE_READ / STORE_WRITE");
    if (st.store_rows.empty()) {
      cairo_set_source_rgb(cr, 0.50, 0.56, 0.52);
      cairo_set_font_size(cr, 14);
      cairo_move_to(cr, kContentX, 160);
      cairo_show_text(cr, "Catalog empty — ingest seed or check token.");
    }
    static const double kTints[][3] = {{0.08, 0.10, 0.16},
                                       {0.08, 0.14, 0.11},
                                       {0.14, 0.10, 0.08},
                                       {0.11, 0.09, 0.14},
                                       {0.09, 0.12, 0.14}};
    for (size_t i = 0; i < st.store_rows.size() && i < kMaxRows; ++i) {
      const int y = 130 + static_cast<int>(i) * (kCardH + kCardGap);
      const auto& t = kTints[i % 5];
      const std::string title = Clip(st.store_rows[i].id, 40);
      const std::string sub =
          Clip(st.store_rows[i].version + "  ·  " + st.store_rows[i].publisher, 48);
      DrawPackageCard(cr,
                      kListX,
                      y,
                      kListW,
                      kCardH,
                      title.c_str(),
                      sub.c_str(),
                      static_cast<int>(i) == st.selected_store,
                      t[0],
                      t[1],
                      t[2]);
    }
  } else if (st.nav == DashNav::Updates) {
    cairo_set_source_rgb(cr, 0.90, 0.95, 0.90);
    cairo_set_font_size(cr, 24);
    cairo_move_to(cr, kContentX, 78);
    cairo_show_text(cr, "Updates");
    cairo_set_source_rgb(cr, 0.55, 0.62, 0.58);
    cairo_set_font_size(cr, 13);
    cairo_move_to(cr, kContentX, 102);
    cairo_show_text(cr, "OS OTA via updated · package catalog via stored");
    DrawButton(cr, kBtnX, 56, kBtnW, kBtnH, "Refresh status", true);

    const std::string ota_sub = std::string("updated: ") + LinkLabel(st.updated_link);
    const std::string slot_sub = "active=" + st.update_slot + "  state=" + st.update_state;
    DrawPackageCard(
        cr, kContentX, 140, 400, 100, "System OTA", ota_sub.c_str(), false, card_a, card_b, card_c);
    DrawPackageCard(cr,
                    kContentX + 420,
                    140,
                    400,
                    100,
                    "Slot",
                    slot_sub.c_str(),
                    false,
                    card_a2,
                    card_b2,
                    card_c2);

    cairo_set_source_rgb(cr, 0.85, 0.92, 0.85);
    cairo_set_font_size(cr, 16);
    cairo_move_to(cr, kContentX, 280);
    cairo_show_text(cr, "Catalog packages");
    if (st.store_rows.empty()) {
      cairo_set_source_rgb(cr, 0.50, 0.56, 0.52);
      cairo_set_font_size(cr, 13);
      cairo_move_to(cr, kContentX, 310);
      cairo_show_text(cr, "No catalog — open Catalog and Refresh.");
    } else {
      const size_t n = std::min(st.store_rows.size(), static_cast<size_t>(5));
      for (size_t i = 0; i < n; ++i) {
        const int y = 300 + static_cast<int>(i) * (kCardH + kCardGap);
        const bool on_device =
            std::find(st.installed.begin(), st.installed.end(), st.store_rows[i].id) !=
            st.installed.end();
        const std::string title = Clip(st.store_rows[i].id, 40);
        const std::string sub =
            Clip(st.store_rows[i].version + (on_device ? "  ·  installed" : "  ·  available"), 48);
        DrawPackageCard(cr,
                        kContentX,
                        y,
                        640,
                        kCardH,
                        title.c_str(),
                        sub.c_str(),
                        false,
                        card_a,
                        card_b,
                        card_c);
      }
    }
  } else {
    cairo_set_source_rgb(cr, 0.90, 0.95, 0.90);
    cairo_set_font_size(cr, 24);
    cairo_move_to(cr, kContentX, 78);
    const char* enroll_title = "Enroll";
    const char* enroll_sub = "Mint terminal profiles (securityd only)";
    if (st.enroll_focus == EnrollFocus::Fleet) {
      enroll_title = "Fleet";
      enroll_sub = "TOFU bindings · enroll.revoke kill-switch";
    } else if (st.enroll_focus == EnrollFocus::Rooms) {
      enroll_title = "Rooms";
      enroll_sub = "Persisted room/lane catalog · mint from selection";
    }
    cairo_show_text(cr, enroll_title);
    cairo_set_source_rgb(cr, 0.55, 0.62, 0.58);
    cairo_set_font_size(cr, 13);
    cairo_move_to(cr, kContentX, 102);
    cairo_show_text(cr, enroll_sub);
    if (st.enroll_focus == EnrollFocus::Fleet) {
      for (size_t i = 0; i < st.fleet.size() && i < kMaxRows; ++i) {
        const auto& row = st.fleet[i];
        const int y = 130 + static_cast<int>(i) * (kCardH + kCardGap);
        const std::string title = Clip(row.scope + "  " + PubShort(row.device_pub_hex), 52);
        DrawPackageCard(cr,
                        kListX,
                        y,
                        kListW,
                        kCardH,
                        title.c_str(),
                        row.revoked ? "REVOKED" : "bound",
                        static_cast<int>(i) == st.selected_fleet,
                        card_a,
                        card_b,
                        card_c);
      }
      DrawButton(cr, kBtnX, kBtn1, kBtnW, kBtnH, "REVOKE", true);
      DrawButton(cr, kBtnX, kBtn2, kBtnW, kBtnH, "REFRESH", true);
      DrawButton(cr, kBtnX, kBtn3, kBtnW, kBtnH, "MINT PANE", true);
    } else if (st.enroll_focus == EnrollFocus::Rooms) {
      for (size_t i = 0; i < st.rooms.size() && i < kMaxRows; ++i) {
        const auto& row = st.rooms[i];
        const int y = 130 + static_cast<int>(i) * (kCardH + kCardGap);
        const std::string title = Clip(row.scope + " · " + row.room_name, 52);
        DrawPackageCard(cr,
                        kListX,
                        y,
                        kListW,
                        kCardH,
                        title.c_str(),
                        row.device_role.c_str(),
                        static_cast<int>(i) == st.selected_room,
                        card_a,
                        card_b,
                        card_c);
      }
      DrawButton(cr, kBtnX, kBtn1, kBtnW, kBtnH, "ADD PRESET", true);
      DrawButton(cr, kBtnX, kBtn2, kBtnW, kBtnH, "MINT ROOM", true);
      DrawButton(cr, kBtnX, kBtn3, kBtnW, kBtnH, "DELETE", true);
      DrawButton(cr, kBtnX, kBtn4, kBtnW, kBtnH, "FLEET", true);
      cairo_set_source_rgb(cr, 0.55, 0.62, 0.58);
      cairo_set_font_size(cr, 12);
      const auto& preset = kPresets[st.preset_idx % kPresetCount];
      cairo_move_to(cr, kBtnX, 372);
      cairo_show_text(cr, Clip(std::string("next add: ") + preset.label, 42).c_str());
      cairo_move_to(cr, kBtnX, 390);
      cairo_show_text(cr, "delete = catalog only (not revoke)");
    } else {
      for (size_t i = 0; i < st.profiles.size() && i < kMaxRows; ++i) {
        const int y = 130 + static_cast<int>(i) * (kCardH + kCardGap);
        const std::string title = Clip(st.profiles[i], 52);
        DrawPackageCard(cr,
                        kListX,
                        y,
                        kListW,
                        kCardH,
                        title.c_str(),
                        "enroll profile",
                        static_cast<int>(i) == st.selected,
                        card_a,
                        card_b,
                        card_c);
      }
      DrawButton(cr, kBtnX, kBtn1, kBtnW, kBtnH, "MINT", true);
      DrawButton(cr, kBtnX, kBtn2, kBtnW, kBtnH, "PRESET", true);
      DrawButton(cr, kBtnX, kBtn3, kBtnW, kBtnH, "SHOW QR", true);
      DrawButton(cr, kBtnX, kBtn4, kBtnW, kBtnH, "ROOMS", true);
      cairo_set_source_rgb(cr, 0.55, 0.62, 0.58);
      cairo_set_font_size(cr, 12);
      const std::string meta = "role=" + st.opt.role + "  scope=" + st.opt.scope +
                               "  hub=" + (st.opt.hub_ipv4.empty() ? "?" : st.opt.hub_ipv4) + ":" +
                               std::to_string(st.opt.hub_port);
      cairo_move_to(cr, kBtnX, 372);
      cairo_show_text(cr, Clip(meta, 42).c_str());
      const auto& preset = kPresets[st.preset_idx % kPresetCount];
      cairo_move_to(cr, kBtnX, 390);
      cairo_show_text(cr, Clip(std::string("preset: ") + preset.label, 42).c_str());
      if (st.qr_size > 0 && st.qr_modules.size() ==
                                static_cast<size_t>(st.qr_size) * static_cast<size_t>(st.qr_size)) {
        const int box = 160;
        const int qx = kBtnX + (kBtnW - box) / 2;
        const int qy = 410;
        cairo_set_source_rgb(cr, 1, 1, 1);
        cairo_rectangle(cr, qx - 6, qy - 6, box + 12, box + 12);
        cairo_fill(cr);
        const double cell = static_cast<double>(box) / static_cast<double>(st.qr_size);
        cairo_set_source_rgb(cr, 0.02, 0.04, 0.03);
        for (int y = 0; y < st.qr_size; ++y) {
          for (int x = 0; x < st.qr_size; ++x) {
            if (!st.qr_modules[static_cast<size_t>(y * st.qr_size + x)])
              continue;
            cairo_rectangle(cr, qx + x * cell, qy + y * cell, cell, cell);
            cairo_fill(cr);
          }
        }
      }
    }
  }
}

void Paint(State& st) {
  if (!st.pixels || st.width < 64 || st.height < 64)
    return;
  cairo_surface_t* cs = cairo_image_surface_create_for_data(static_cast<unsigned char*>(st.pixels),
                                                            CAIRO_FORMAT_ARGB32,
                                                            st.width,
                                                            st.height,
                                                            st.width * 4);
  cairo_t* cr = cairo_create(cs);

  // Dark Hub shell (matches PLNA OS HUD).
  cairo_set_source_rgb(cr, 0.027, 0.039, 0.059);
  cairo_paint(cr);

  cairo_rectangle(cr, 0, 0, kSideW, st.height);
  cairo_set_source_rgb(cr, 0.035, 0.048, 0.070);
  cairo_fill(cr);
  cairo_set_source_rgb(cr, 0.08, 0.12, 0.10);
  cairo_set_line_width(cr, 1.0);
  cairo_move_to(cr, kSideW - 0.5, 0);
  cairo_line_to(cr, kSideW - 0.5, st.height);
  cairo_stroke(cr);

  cairo_set_source_rgb(cr, 0.22, 1.0, 0.08);
  cairo_set_font_size(cr, 22);
  cairo_move_to(cr, 24, 42);
  cairo_show_text(cr, "PLNA");
  cairo_set_source_rgb(cr, 0.55, 0.65, 0.58);
  cairo_set_font_size(cr, 12);
  cairo_move_to(cr, 24, 62);
  cairo_show_text(cr, "Store  ·  devopstem");

  DrawNavItem(cr, 0, "Home", st.nav == DashNav::Home);
  DrawNavItem(cr, 1, "Installed", st.nav == DashNav::Installed);
  DrawNavItem(cr, 2, "Catalog", st.nav == DashNav::Catalog);
  DrawNavItem(cr, 3, "Updates", st.nav == DashNav::Updates);
  DrawNavItem(cr, 4, "Enroll", st.nav == DashNav::Enroll);
  DrawNavItem(cr, 5, "Settings", st.nav == DashNav::Settings);

  // Broker health — top-right (admin glance).
  int pill_x = st.width - 16;
  DrawLinkPill(cr, &pill_x, 14, "netd", st.netd_link);
  DrawLinkPill(cr, &pill_x, 14, "ipcd", st.ipcd_link);

  const std::string& line = (st.nav == DashNav::Enroll)    ? st.status
                            : (st.nav == DashNav::Updates) ? st.update_status
                                                           : st.store_status;
  cairo_set_source_rgb(cr, 0.55, 0.62, 0.58);
  cairo_set_font_size(cr, 12);
  cairo_move_to(cr, kContentX, 48);
  cairo_show_text(cr, Clip(line, 70).c_str());

  const double card_a = 0.08, card_b = 0.10, card_c = 0.14;
  const double card_a2 = 0.09, card_b2 = 0.12, card_c2 = 0.11;

  PaintNavPages(cr, st, card_a, card_b, card_c, card_a2, card_b2, card_c2);

  cairo_destroy(cr);
  cairo_surface_destroy(cs);
  st.dirty = false;
}

void EnsureBuffer(State& st) {
  if (st.buffer) {
    wl_buffer_destroy(st.buffer);
    st.buffer = nullptr;
    if (st.pixels) {
      ::munmap(st.pixels, st.buf_size);
      st.pixels = nullptr;
    }
  }
  st.buf_size = static_cast<size_t>(st.width) * static_cast<size_t>(st.height) * 4;
  const int fd = ::memfd_create("hub-dash", MFD_CLOEXEC);
  if (fd < 0)
    return;
  if (::ftruncate(fd, static_cast<off_t>(st.buf_size)) < 0) {
    ::close(fd);
    return;
  }
  st.pixels = ::mmap(nullptr, st.buf_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (st.pixels == MAP_FAILED) {
    st.pixels = nullptr;
    ::close(fd);
    return;
  }
  wl_shm_pool* pool = wl_shm_create_pool(st.shm, fd, static_cast<int32_t>(st.buf_size));
  ::close(fd);
  st.buffer =
      wl_shm_pool_create_buffer(pool, 0, st.width, st.height, st.width * 4, WL_SHM_FORMAT_ARGB8888);
  wl_shm_pool_destroy(pool);
}

void Commit(State& st) {
  if (!st.configured)
    return;
  EnsureBuffer(st);
  Paint(st);
  if (!st.buffer)
    return;
  wl_surface_attach(st.surface, st.buffer, 0, 0);
  wl_surface_damage(st.surface, 0, 0, st.width, st.height);
  wl_surface_commit(st.surface);
}

bool HitCard(double x, double y, int index) {
  const int top = 130 + index * (kCardH + kCardGap);
  return Hit(x, y, kListX, top, kListW, kCardH);
}

int HitHubCell(double x, double y) {
  for (int i = 0; i < kHubCellCount; ++i) {
    int cx = 0, cy = 0, cw = 0, ch = 0;
    HubCellRect(i, &cx, &cy, &cw, &ch);
    if (Hit(x, y, cx, cy, cw, ch))
      return i;
  }
  return -1;
}

void PointerMotion(void* data, wl_pointer*, uint32_t, wl_fixed_t sx, wl_fixed_t sy) {
  auto* st = static_cast<State*>(data);
  st->px = wl_fixed_to_double(sx);
  st->py = wl_fixed_to_double(sy);
  if (st->nav != DashNav::Home) {
    if (st->hover_cell != -1) {
      st->hover_cell = -1;
      st->dirty = true;
      Commit(*st);
    }
    return;
  }
  const int cell = HitHubCell(st->px, st->py);
  if (cell != st->hover_cell) {
    st->hover_cell = cell;
    st->dirty = true;
    Commit(*st);
  }
}
void PointerButton(void* data, wl_pointer*, uint32_t, uint32_t, uint32_t button, uint32_t state) {
  auto* st = static_cast<State*>(data);
  if (button != 0x110u || state != WL_POINTER_BUTTON_STATE_PRESSED)
    return;

  // Sidebar nav
  for (int i = 0; i < kNavCount; ++i) {
    if (!Hit(st->px, st->py, 12, NavY(i), kSideW - 24, kNavH))
      continue;
    if (i == 0) {
      st->nav = DashNav::Home;
      RefreshInstalled(*st);
      RefreshBrokers(*st);
    } else if (i == 1) {
      st->nav = DashNav::Installed;
      RefreshInstalled(*st);
      st->store_status = "installed " + std::to_string(st->installed.size());
    } else if (i == 2) {
      st->nav = DashNav::Catalog;
      ApplyCatalog(*st, DoCatalog(st->opt));
    } else if (i == 3) {
      st->nav = DashNav::Updates;
      RefreshBrokers(*st);
      ApplyCatalog(*st, DoCatalog(st->opt));
      RefreshInstalled(*st);
    } else if (i == 4) {
      st->nav = DashNav::Enroll;
      RefreshList(*st);
      RefreshRooms(*st);
      RefreshFleet(*st);
    } else {
      st->nav = DashNav::Settings;
      RefreshBrokers(*st);
      st->store_status = "Settings — read-only · F2 for Control Plane";
    }
    st->dirty = true;
    Commit(*st);
    return;
  }

  if (st->nav == DashNav::Home) {
    // Brokers refresh glyph — re-probe without leaving Home.
    {
      int rx = 0, ry = 0, rw = 0, rh = 0;
      BrokersRefreshRect(&rx, &ry, &rw, &rh);
      if (Hit(st->px, st->py, rx, ry, rw, rh)) {
        RefreshBrokers(*st);
        st->store_status = std::string("refreshed · ipcd=") + LinkLabel(st->ipcd_link) +
                           " netd=" + LinkLabel(st->netd_link) +
                           " stored=" + LinkLabel(st->stored_link) +
                           " updated=" + LinkLabel(st->updated_link);
        st->dirty = true;
        Commit(*st);
        return;
      }
    }
    const int cell = HitHubCell(st->px, st->py);
    if (cell < 0)
      return;
    switch (static_cast<HubCell>(cell)) {
      case HubCell::Apps:
        st->nav = DashNav::Installed;
        RefreshInstalled(*st);
        st->store_status = "installed " + std::to_string(st->installed.size());
        break;
      case HubCell::Catalog:
        st->nav = DashNav::Catalog;
        ApplyCatalog(*st, DoCatalog(st->opt));
        break;
      case HubCell::Updates:
        st->nav = DashNav::Updates;
        RefreshBrokers(*st);
        ApplyCatalog(*st, DoCatalog(st->opt));
        RefreshInstalled(*st);
        break;
      case HubCell::Settings:
        st->nav = DashNav::Settings;
        RefreshBrokers(*st);
        st->store_status = "Settings — read-only · F2 for Control Plane";
        break;
      case HubCell::Brokers:
        // Body click = same as refresh (status glance stays on Home).
        RefreshBrokers(*st);
        st->store_status =
            std::string("ipcd=") + LinkLabel(st->ipcd_link) + " netd=" + LinkLabel(st->netd_link) +
            " stored=" + LinkLabel(st->stored_link) + " updated=" + LinkLabel(st->updated_link);
        break;
      case HubCell::Seeds:
        // Local seed-packages → ingest into hub store for terminal enroll.
        st->nav = DashNav::Catalog;
        ApplyCatalog(*st, DoCatalog(st->opt));
        st->store_status = "Seeds = plna/seed-packages → Ingest (terminals get signed .plna)";
        break;
    }
    st->dirty = true;
    Commit(*st);
    return;
  }

  if (st->nav == DashNav::Updates) {
    if (Hit(st->px, st->py, kBtnX, 56, kBtnW, kBtnH)) {
      RefreshBrokers(*st);
      ApplyCatalog(*st, DoCatalog(st->opt));
      RefreshInstalled(*st);
      st->dirty = true;
      Commit(*st);
    }
    return;
  }

  if (st->nav == DashNav::Settings) {
    if (Hit(st->px, st->py, kBtnX, 56, kBtnW, kBtnH)) {
      RefreshBrokers(*st);
      st->store_status = std::string("brokers · ipcd=") + LinkLabel(st->ipcd_link) +
                         " netd=" + LinkLabel(st->netd_link);
      st->dirty = true;
      Commit(*st);
    }
    // "Open system Settings" card — informational only (F2 in shell).
    if (Hit(st->px, st->py, kContentX + 420, 250, 400, 100)) {
      st->store_status = "Open plna-shell → press F2 (Owner PIN)";
      st->dirty = true;
      Commit(*st);
    }
    if (Hit(st->px, st->py, kContentX + 420, 130, 400, 100)) {
      RefreshBrokers(*st);
      st->dirty = true;
      Commit(*st);
    }
    if (Hit(st->px, st->py, kContentX, 250, 400, 100)) {
      st->nav = DashNav::Updates;
      RefreshBrokers(*st);
      st->dirty = true;
      Commit(*st);
    }
    return;
  }

  if (st->nav == DashNav::Installed) {
    if (Hit(st->px, st->py, kBtnX, 56, kBtnW, kBtnH)) {
      RefreshInstalled(*st);
      st->store_status = "installed " + std::to_string(st->installed.size());
      st->dirty = true;
      Commit(*st);
      return;
    }
    for (size_t i = 0; i < st->installed.size() && i < kMaxRows; ++i) {
      if (HitCard(st->px, st->py, static_cast<int>(i))) {
        st->selected_installed = static_cast<int>(i);
        st->store_status = "selected " + st->installed[i];
        st->dirty = true;
        Commit(*st);
        return;
      }
    }
    return;
  }

  if (st->nav == DashNav::Enroll) {
    if (st->enroll_focus == EnrollFocus::Fleet) {
      if (Hit(st->px, st->py, kBtnX, kBtn1, kBtnW, kBtnH)) {
        (void)RevokeSelected(*st);
        st->dirty = true;
        Commit(*st);
        return;
      }
      if (Hit(st->px, st->py, kBtnX, kBtn2, kBtnW, kBtnH)) {
        RefreshFleet(*st);
        st->status = "fleet " + std::to_string(st->fleet.size());
        st->dirty = true;
        Commit(*st);
        return;
      }
      if (Hit(st->px, st->py, kBtnX, kBtn3, kBtnW, kBtnH)) {
        st->enroll_focus = EnrollFocus::Profiles;
        ClearQr(*st);
        st->status = "mint pane";
        st->dirty = true;
        Commit(*st);
        return;
      }
      for (size_t i = 0; i < st->fleet.size() && i < kMaxRows; ++i) {
        if (HitCard(st->px, st->py, static_cast<int>(i))) {
          st->selected_fleet = static_cast<int>(i);
          st->status = "selected " + st->fleet[i].scope;
          st->dirty = true;
          Commit(*st);
          return;
        }
      }
      return;
    }
    if (st->enroll_focus == EnrollFocus::Rooms) {
      if (Hit(st->px, st->py, kBtnX, kBtn1, kBtnW, kBtnH)) {
        (void)UpsertRoomFromPreset(*st);
        st->preset_idx = (st->preset_idx + 1) % kPresetCount;
        st->dirty = true;
        Commit(*st);
        return;
      }
      if (Hit(st->px, st->py, kBtnX, kBtn2, kBtnW, kBtnH)) {
        if (MintFromSelectedRoom(*st)) {
          st->enroll_focus = EnrollFocus::Profiles;
          ClearQr(*st);
          RefreshList(*st);
          if (!st->profiles.empty()) {
            st->selected = 0;
            (void)LoadSelectedQr(*st);
          }
        }
        st->dirty = true;
        Commit(*st);
        return;
      }
      if (Hit(st->px, st->py, kBtnX, kBtn3, kBtnW, kBtnH)) {
        (void)DeleteSelectedRoom(*st);
        st->dirty = true;
        Commit(*st);
        return;
      }
      if (Hit(st->px, st->py, kBtnX, kBtn4, kBtnW, kBtnH)) {
        st->enroll_focus = EnrollFocus::Fleet;
        ClearQr(*st);
        RefreshFleet(*st);
        st->status = "fleet " + std::to_string(st->fleet.size());
        st->dirty = true;
        Commit(*st);
        return;
      }
      for (size_t i = 0; i < st->rooms.size() && i < kMaxRows; ++i) {
        if (HitCard(st->px, st->py, static_cast<int>(i))) {
          st->selected_room = static_cast<int>(i);
          ApplyRoomSelection(*st);
          st->dirty = true;
          Commit(*st);
          return;
        }
      }
      return;
    }
    if (Hit(st->px, st->py, kBtnX, kBtn1, kBtnW, kBtnH)) {
      MintProfile(*st);
      st->dirty = true;
      Commit(*st);
      return;
    }
    if (Hit(st->px, st->py, kBtnX, kBtn2, kBtnW, kBtnH)) {
      st->preset_idx = (st->preset_idx + 1) % kPresetCount;
      ApplyEnrollPreset(*st);
      st->dirty = true;
      Commit(*st);
      return;
    }
    if (Hit(st->px, st->py, kBtnX, kBtn3, kBtnW, kBtnH)) {
      (void)LoadSelectedQr(*st);
      st->dirty = true;
      Commit(*st);
      return;
    }
    if (Hit(st->px, st->py, kBtnX, kBtn4, kBtnW, kBtnH)) {
      st->enroll_focus = EnrollFocus::Rooms;
      ClearQr(*st);
      RefreshRooms(*st);
      st->dirty = true;
      Commit(*st);
      return;
    }
    for (size_t i = 0; i < st->profiles.size() && i < kMaxRows; ++i) {
      if (HitCard(st->px, st->py, static_cast<int>(i))) {
        st->selected = static_cast<int>(i);
        st->status = "selected " + st->profiles[i];
        (void)LoadSelectedQr(*st);
        st->dirty = true;
        Commit(*st);
        return;
      }
    }
    return;
  }

  // Catalog
  if (Hit(st->px, st->py, kBtnX, kBtn1, kBtnW, kBtnH)) {
    ApplyCatalog(*st, DoCatalog(st->opt));
    st->dirty = true;
    Commit(*st);
    return;
  }
  if (Hit(st->px, st->py, kBtnX, kBtn2, kBtnW, kBtnH)) {
    if (st->store_rows.empty() || st->selected_store < 0 ||
        st->selected_store >= static_cast<int>(st->store_rows.size())) {
      st->store_status = "DENIED: no package selected";
    } else {
      const auto& row = st->store_rows[static_cast<size_t>(st->selected_store)];
      const auto inst = DoInstall(st->opt, row.id, row.version);
      st->store_status = inst.status;
      if (inst.ok)
        RefreshInstalled(*st);
      if (!inst.ok && st->opt.token.empty()) {
        st->store_rows.clear();
        st->selected_store = 0;
      }
    }
    st->dirty = true;
    Commit(*st);
    return;
  }
  if (Hit(st->px, st->py, kBtnX, kBtn3, kBtnW, kBtnH)) {
    std::string path;
    std::string why;
    if (!FirstSeedPlna(st->opt.root, &path, &why)) {
      st->store_status = why.empty() ? "DENIED: no seed package" : why;
    } else {
      const auto ing = DoIngest(st->opt, path);
      st->store_status = ing.status;
      if (ing.ok) {
        ApplyCatalog(*st, DoCatalog(st->opt));
      } else if (st->opt.token.empty()) {
        st->store_rows.clear();
        st->selected_store = 0;
      }
    }
    st->dirty = true;
    Commit(*st);
    return;
  }
  for (size_t i = 0; i < st->store_rows.size() && i < kMaxRows; ++i) {
    if (HitCard(st->px, st->py, static_cast<int>(i))) {
      st->selected_store = static_cast<int>(i);
      st->store_status = "selected " + st->store_rows[i].id + " " + st->store_rows[i].version;
      st->dirty = true;
      Commit(*st);
      return;
    }
  }
}
void PointerEnter(void* data, wl_pointer*, uint32_t, wl_surface*, wl_fixed_t sx, wl_fixed_t sy) {
  auto* st = static_cast<State*>(data);
  st->px = wl_fixed_to_double(sx);
  st->py = wl_fixed_to_double(sy);
}
void PointerLeave(void*, wl_pointer*, uint32_t, wl_surface*) {}
void PointerAxis(void*, wl_pointer*, uint32_t, uint32_t, wl_fixed_t) {}
void PointerFrame(void*, wl_pointer*) {}
void PointerAxisSource(void*, wl_pointer*, uint32_t) {}
void PointerAxisStop(void*, wl_pointer*, uint32_t, uint32_t) {}
void PointerAxisDiscrete(void*, wl_pointer*, uint32_t, int32_t) {}
void PointerAxisValue120(void*, wl_pointer*, uint32_t, int32_t) {}
void PointerAxisRelativeDirection(void*, wl_pointer*, uint32_t, uint32_t) {}
void PointerWarp(void*, wl_pointer*, wl_fixed_t, wl_fixed_t) {}
const wl_pointer_listener kPointerListener = {
    .enter = PointerEnter,
    .leave = PointerLeave,
    .motion = PointerMotion,
    .button = PointerButton,
    .axis = PointerAxis,
    .frame = PointerFrame,
    .axis_source = PointerAxisSource,
    .axis_stop = PointerAxisStop,
    .axis_discrete = PointerAxisDiscrete,
    .axis_value120 = PointerAxisValue120,
    .axis_relative_direction = PointerAxisRelativeDirection,
    .warp = PointerWarp,
};

void SeatCaps(void* data, wl_seat* seat, uint32_t caps) {
  auto* st = static_cast<State*>(data);
  if ((caps & WL_SEAT_CAPABILITY_POINTER) && !st->pointer) {
    st->pointer = wl_seat_get_pointer(seat);
    wl_pointer_add_listener(st->pointer, &kPointerListener, st);
  }
}
void SeatName(void*, wl_seat*, const char*) {}
const wl_seat_listener kSeatListener = {SeatCaps, SeatName};

void RegistryGlobal(
    void* data, wl_registry* registry, uint32_t name, const char* iface, uint32_t version) {
  (void)version;
  auto* st = static_cast<State*>(data);
  if (std::strcmp(iface, "wl_compositor") == 0) {
    st->compositor =
        static_cast<wl_compositor*>(wl_registry_bind(registry, name, &wl_compositor_interface, 4));
  } else if (std::strcmp(iface, "wl_shm") == 0) {
    st->shm = static_cast<wl_shm*>(wl_registry_bind(registry, name, &wl_shm_interface, 1));
  } else if (std::strcmp(iface, "xdg_wm_base") == 0) {
    st->wm_base =
        static_cast<xdg_wm_base*>(wl_registry_bind(registry, name, &xdg_wm_base_interface, 1));
  } else if (std::strcmp(iface, "wl_seat") == 0) {
    st->seat = static_cast<wl_seat*>(
        wl_registry_bind(registry, name, &wl_seat_interface, version >= 5 ? 5 : version));
    wl_seat_add_listener(st->seat, &kSeatListener, st);
  }
}
void RegistryRemove(void*, wl_registry*, uint32_t) {}
const wl_registry_listener kRegistryListener = {RegistryGlobal, RegistryRemove};

void XdgPing(void*, xdg_wm_base* wm, uint32_t serial) {
  xdg_wm_base_pong(wm, serial);
}
const xdg_wm_base_listener kWmListener = {XdgPing};

void XdgConfigure(void* data, xdg_surface* surf, uint32_t serial) {
  auto* st = static_cast<State*>(data);
  xdg_surface_ack_configure(surf, serial);
  st->configured = true;
  Commit(*st);
}
const xdg_surface_listener kXdgSurfListener = {XdgConfigure};

void TopConfigure(void* data, xdg_toplevel*, int32_t w, int32_t h, wl_array*) {
  auto* st = static_cast<State*>(data);
  if (w > 0)
    st->width = w;
  if (h > 0)
    st->height = h;
}
void TopClose(void* data, xdg_toplevel*) {
  static_cast<State*>(data)->running = false;
}
void TopBounds(void*, xdg_toplevel*, int32_t, int32_t) {}
void TopCaps(void*, xdg_toplevel*, wl_array*) {}
const xdg_toplevel_listener kTopListener = {TopConfigure, TopClose, TopBounds, TopCaps};

void PrintHelp() {
  std::cerr << "hub-dashboard — enroll + hub store (Security by devopstem)\n"
            << "  hub-dashboard --list --enrolls-dir <dir>\n"
            << "  hub-dashboard --mint --root <sysroot> --token <tok> ...\n"
            << "  hub-dashboard --revoke <device_pub64hex> [--scope <s>] --root --token\n"
            << "  hub-dashboard --rotate-hub-keys --root <sysroot> --token <tok>\n"
            << "      (stdin: exactly 3 recovery share lines; never argv — fail closed)\n"
            << "  hub-dashboard --store-list [--root <sysroot>] [--token <tok>]\n"
            << "  hub-dashboard --store-install <id> <ver> [--root] [--token]\n"
            << "  hub-dashboard --store-ingest <abs-path> [--root] [--token]\n"
            << "  hub-dashboard   (Wayland when WAYLAND_DISPLAY is set)\n"
            << "Mint/revoke/rotate via ipcd→securityd. No site-hub.seed in the app.\n";
}

// cppsecurity:S5145 — never stream tainted status/paths to stdout.
// Classify internally, emit allowlisted literals only (fail closed).
void EmitHeadlessDeny(const std::string& status) {
  if (status.find("missing capability token") != std::string::npos) {
    std::cout << "DENIED: missing capability token\n";
    return;
  }
  if (status.find("id/version") != std::string::npos) {
    std::cout << "DENIED: package id/version\n";
    return;
  }
  if (status.find("symlink") != std::string::npos) {
    std::cout << "DENIED: symlink denied\n";
    return;
  }
  if (status.find("ipcd.sock") != std::string::npos ||
      status.find("connect failed") != std::string::npos) {
    // Relative broker path literal — no sysroot echo (injection + leak).
    std::cout << "DENIED: connect failed: /run/plna-app-ipc/ipcd.sock\n";
    return;
  }
  if (status.find("path escape") != std::string::npos ||
      status.find("ingest path") != std::string::npos ||
      status.find("seed-packages") != std::string::npos) {
    std::cout << "DENIED: ingest path\n";
    return;
  }
  std::cout << "DENIED\n";
}

int HeadlessRevoke(State& st) {
  if (st.opt.token.empty()) {
    EmitHeadlessDeny("missing capability token");
    return 1;
  }
  if (!PubHex64Ok(st.opt.revoke_pub)) {
    std::cout << "DENIED: device_pub\n";
    return 1;
  }
  if (!st.opt.revoke_scope.empty() && (st.opt.revoke_scope.find("..") != std::string::npos ||
                                       st.opt.revoke_scope.find('/') != std::string::npos)) {
    std::cout << "DENIED: scope\n";
    return 1;
  }
  nlohmann::json body = {
      {"device_pub", st.opt.revoke_pub}, {"scope", st.opt.revoke_scope}, {"reason", "operator"}};
  const auto res = BrokerCall(st.opt, kSecurityd, "enroll.revoke", kEnrollMint, body);
  if (!res.ok) {
    EmitHeadlessDeny(res.error.empty() ? "DENIED: enroll.revoke" : res.error);
    return 1;
  }
  std::cout << (res.body.value("already", false) ? "already\n" : "revoked\n");
  return 0;
}

void ScrubString(std::string* s) {
  if (!s || s->empty())
    return;
  explicit_bzero(s->data(), s->size());
  s->clear();
  s->shrink_to_fit();
}

int HeadlessRotateHubKeys(State& st) {
  if (st.opt.token.empty()) {
    EmitHeadlessDeny("missing capability token");
    return 1;
  }
  // Shares never on argv (ps leak). Exactly 3 non-empty lines from stdin.
  std::vector<std::string> shares;
  shares.reserve(3);
  for (int i = 0; i < 3; ++i) {
    std::string line;
    if (!std::getline(std::cin, line)) {
      for (auto& s : shares)
        ScrubString(&s);
      std::cout << "DENIED: need 3 recovery shares on stdin\n";
      return 1;
    }
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' '))
      line.pop_back();
    size_t start = 0;
    while (start < line.size() && line[start] == ' ')
      ++start;
    if (start > 0)
      line.erase(0, start);
    if (line.empty()) {
      for (auto& s : shares)
        ScrubString(&s);
      ScrubString(&line);
      std::cout << "DENIED: empty share line\n";
      return 1;
    }
    shares.push_back(std::move(line));
  }
  nlohmann::json arr = nlohmann::json::array();
  for (const auto& s : shares)
    arr.push_back(s);
  nlohmann::json body = {{"shares", std::move(arr)}};
  const auto res = BrokerCall(st.opt, kSecurityd, "enroll.rotate_hub_keys", kEnrollMint, body);
  for (auto& s : shares)
    ScrubString(&s);
  if (body.contains("shares") && body["shares"].is_array()) {
    for (auto& el : body["shares"]) {
      if (el.is_string()) {
        auto tmp = el.get<std::string>();
        ScrubString(&tmp);
        el = "";
      }
    }
  }
  if (!res.ok) {
    EmitHeadlessDeny(res.error.empty() ? "DENIED: enroll.rotate_hub_keys" : res.error);
    return 1;
  }
  // Public material only — never echo shares.
  const auto epoch = res.body.value("epoch", 0);
  const auto pub = res.body.value("new_hub_pub", "");
  if (epoch < 1 || pub.size() != 64) {
    std::cout << "DENIED: rotate response\n";
    return 1;
  }
  std::cout << "rotated epoch=" << epoch << " new_hub_pub=" << pub << "\n";
  return 0;
}

int HeadlessStoreList(const State& st) {
  const auto cat = DoCatalog(st.opt);
  if (!cat.ok) {
    EmitHeadlessDeny(cat.status);
    return 1;
  }
  nlohmann::json arr = nlohmann::json::array();
  for (const auto& row : cat.rows) {
    nlohmann::json o = nlohmann::json::object();
    o["id"] = row.id;
    o["version"] = row.version;
    o["publisher"] = row.publisher;
    arr.push_back(std::move(o));
  }
  std::cout << arr.dump() << "\n";
  return 0;
}

int HeadlessStoreInstall(const State& st) {
  const auto inst = DoInstall(st.opt, st.opt.install_id, st.opt.install_ver);
  if (!inst.ok) {
    EmitHeadlessDeny(inst.status);
    return 1;
  }
  std::cout << inst.body.dump() << "\n";
  return 0;
}

int HeadlessStoreIngest(const State& st) {
  const auto ing = DoIngest(st.opt, st.opt.ingest_path);
  if (!ing.ok) {
    EmitHeadlessDeny(ing.status);
    return 1;
  }
  std::cout << ing.body.dump() << "\n";
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  State st;
  int i = 1;
  while (i < argc) {
    const std::string a = argv[i++];
    auto take = [&]() -> const char* {
      if (i >= argc)
        return nullptr;
      return argv[i++];
    };
    if (a == "--enrolls-dir") {
      if (const char* v = take())
        st.opt.enrolls_dir = v;
    } else if (a == "--hub-id") {
      if (const char* v = take())
        st.opt.hub_id = v;
    } else if (a == "--hub-ipv4") {
      if (const char* v = take())
        st.opt.hub_ipv4 = v;
    } else if (a == "--hub-port") {
      if (const char* v = take())
        st.opt.hub_port = std::stoi(v);
    } else if (a == "--role") {
      if (const char* v = take())
        st.opt.role = v;
    } else if (a == "--site") {
      if (const char* v = take())
        st.opt.site = v;
    } else if (a == "--scope") {
      if (const char* v = take()) {
        st.opt.scope = v;
        if (st.opt.headless_revoke)
          st.opt.revoke_scope = st.opt.scope;
      }
    } else if (a == "--name") {
      if (const char* v = take())
        st.opt.name = v;
    } else if (a == "--ttl-sec") {
      if (const char* v = take())
        st.opt.ttl_sec = std::stoi(v);
    } else if (a == "--root") {
      if (const char* v = take())
        st.opt.root = v;
    } else if (a == "--token") {
      if (const char* v = take())
        st.opt.token = v;
    } else if (a == "--list")
      st.opt.headless_list = true;
    else if (a == "--mint")
      st.opt.headless_mint = true;
    else if (a == "--revoke") {
      const char* v = take();
      if (!v) {
        std::cerr << "DENIED: --revoke needs <device_pub_hex64>\n";
        return 2;
      }
      st.opt.revoke_pub = v;
      st.opt.headless_revoke = true;
    } else if (a == "--rotate-hub-keys") {
      st.opt.headless_rotate = true;
    } else if (a == "--store-list")
      st.opt.store_list = true;
    else if (a == "--store-install") {
      const char* id = take();
      const char* ver = take();
      if (!id || !ver) {
        std::cerr << "DENIED: --store-install needs <id> <ver>\n";
        return 2;
      }
      st.opt.install_id = id;
      st.opt.install_ver = ver;
      st.opt.store_install = true;
    } else if (a == "--store-ingest") {
      const char* v = take();
      if (!v) {
        std::cerr << "DENIED: --store-ingest needs <abs-path>\n";
        return 2;
      }
      st.opt.ingest_path = v;
      st.opt.store_ingest = true;
    } else if (a == "--help") {
      PrintHelp();
      return 0;
    }
  }

  if (st.opt.root.empty()) {
    if (const char* e = std::getenv("PLNA_SYSROOT")) {
      if (*e)
        st.opt.root = e;
    }
  }
  if (st.opt.root.empty())
    st.opt.root = "sysroot";
  if (st.opt.token.empty()) {
    if (const char* e = std::getenv("PLNA_CAP_TOKEN")) {
      if (*e)
        st.opt.token = e;
    }
  }

  const int modes = (st.opt.headless_list ? 1 : 0) + (st.opt.headless_mint ? 1 : 0) +
                    (st.opt.headless_revoke ? 1 : 0) + (st.opt.headless_rotate ? 1 : 0) +
                    (st.opt.store_list ? 1 : 0) + (st.opt.store_install ? 1 : 0) +
                    (st.opt.store_ingest ? 1 : 0);
  if (modes > 1) {
    std::cerr << "DENIED: conflicting commands\n";
    return 2;
  }
  if (st.opt.store_list)
    return HeadlessStoreList(st);
  if (st.opt.store_install)
    return HeadlessStoreInstall(st);
  if (st.opt.store_ingest)
    return HeadlessStoreIngest(st);
  if (st.opt.headless_revoke)
    return HeadlessRevoke(st);
  if (st.opt.headless_rotate)
    return HeadlessRotateHubKeys(st);

  EnsureHubEndpoint(&st.opt);
  RefreshList(st);
  RefreshInstalled(st);
  RefreshBrokers(st);
  if (!st.opt.token.empty()) {
    ApplyCatalog(st, DoCatalog(st.opt));
  }

  if (st.opt.headless_list) {
    for (const auto& p : st.profiles)
      std::cout << p << "\n";
    std::cout << "count=" << st.profiles.size() << "\n";
    return 0;
  }
  if (st.opt.headless_mint) {
    return MintProfile(st) ? 0 : 1;
  }

  st.display = wl_display_connect(nullptr);
  if (!st.display) {
    std::cerr << "hub-dashboard: no Wayland display (use --list/--mint/--store-list)\n";
    return 1;
  }
  st.registry = wl_display_get_registry(st.display);
  wl_registry_add_listener(st.registry, &kRegistryListener, &st);
  wl_display_roundtrip(st.display);
  if (!st.compositor || !st.shm || !st.wm_base) {
    std::cerr << "hub-dashboard: missing Wayland globals\n";
    return 1;
  }
  xdg_wm_base_add_listener(st.wm_base, &kWmListener, &st);
  st.surface = wl_compositor_create_surface(st.compositor);
  st.xdg_surf = xdg_wm_base_get_xdg_surface(st.wm_base, st.surface);
  xdg_surface_add_listener(st.xdg_surf, &kXdgSurfListener, &st);
  st.toplevel = xdg_surface_get_toplevel(st.xdg_surf);
  xdg_toplevel_add_listener(st.toplevel, &kTopListener, &st);
  xdg_toplevel_set_title(st.toplevel, "PLNA Store");
  xdg_toplevel_set_app_id(st.toplevel, "com.plna.hub.dashboard");
  wl_surface_commit(st.surface);

  const int fd = wl_display_get_fd(st.display);
  while (st.running) {
    while (wl_display_prepare_read(st.display) != 0) {
      if (wl_display_dispatch_pending(st.display) < 0) {
        st.running = false;
        break;
      }
    }
    wl_display_flush(st.display);
    pollfd pfd{fd, POLLIN, 0};
    if (::poll(&pfd, 1, 100) < 0)
      break;
    if (pfd.revents & POLLIN) {
      wl_display_read_events(st.display);
      if (wl_display_dispatch_pending(st.display) < 0)
        break;
    } else {
      wl_display_cancel_read(st.display);
    }
    RefreshBrokersIfDue(st, false);
    if (st.dirty)
      Commit(st);
  }
  return 0;
}
