#include "hub_home_wl.hpp"

#include "hub_claim.hpp"
#include "hub_oobe_wl.hpp"
#include "scancode_text.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <unordered_set>

#include <nlohmann/json.hpp>

#include "plna/harden/owner_pin.hpp"

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace plna::shell {
namespace {

void Scrub(std::string* s) {
  if (!s || s->empty()) return;
  explicit_bzero(s->data(), s->size());
  s->clear();
}

bool Hit(double x, double y, double bx, double by, double w, double h) {
  return x >= bx && x <= bx + w && y >= by && y <= by + h;
}

bool AppendLockKey(std::string* field, uint32_t linux_code, bool shift,
                   size_t max_len, bool caps) {
  return AppendUsQwerty(field, linux_code, shift, max_len, caps);
}

std::string* ActiveRecoveryField(HubHomeUi* ui) {
  if (!ui || !ui->recovery_mode) return nullptr;
  if (ui->recovery_phase == 0) return &ui->recovery_input;
  if (ui->recovery_phase == 1) return &ui->recovery_new_pin;
  return &ui->recovery_new_confirm;
}

std::string NormalizeRecoveryCode(std::string_view in) {
  std::string code;
  code.reserve(in.size());
  for (unsigned char c : in) {
    if (c == '-' || c == ' ') continue;
    code.push_back(static_cast<char>(std::toupper(c)));
  }
  return code;
}

bool TryUnlock(HubHomeUi* ui, const std::string& root) {
  const bool ru = ui->lang == "ru";
  auto r = plna::harden::CheckOwnerPin(root, ui->lock_password);
  if (!r.ok) {
    if (r.error.find("not configured") != std::string::npos ||
        r.error.find("salt") != std::string::npos) {
      ui->lock_error = ru ? "Пароль не настроен" : "Password not configured";
    } else {
      ui->lock_error = ru ? "Неверный пароль" : "Wrong password";
    }
    ui->shake = 1.0;
    Scrub(&ui->lock_password);
    return true;
  }
  Scrub(&ui->lock_password);
  ui->lock_error.clear();
  ui->locked = false;
  ui->panel = HubHomePanel::None;
  ui->f2_streak = 0;
  return true;
}

bool AdvanceRecovery(HubHomeUi* ui, const std::string& root) {
  const bool ru = ui->lang == "ru";
  if (ui->recovery_phase == 0) {
    if (ui->recovery_input.size() < 16) {
      ui->lock_error = ru ? "Введите код восстановления" : "Enter recovery code";
      ui->shake = 1.0;
      return true;
    }
    ui->recovery_phase = 1;
    ui->lock_error.clear();
    return true;
  }
  if (ui->recovery_phase == 1) {
    std::string err;
    if (!ValidHubPassword(ui->recovery_new_pin, &err)) {
      ui->lock_error = ru ? "Слабый пароль" : err;
      ui->shake = 1.0;
      return true;
    }
    ui->recovery_phase = 2;
    Scrub(&ui->recovery_new_confirm);
    ui->lock_error.clear();
    return true;
  }
  if (ui->recovery_new_pin != ui->recovery_new_confirm) {
    ui->lock_error = ru ? "Пароли не совпали — начните снова"
                        : "Mismatch — start over";
    ui->shake = 1.0;
    Scrub(&ui->recovery_new_pin);
    Scrub(&ui->recovery_new_confirm);
    ui->recovery_phase = 1;
    return true;
  }
  auto code = NormalizeRecoveryCode(ui->recovery_input);
  auto r = plna::harden::RecoverOwnerPin(root, code, ui->recovery_new_pin);
  Scrub(&code);
  if (!r.ok) {
    ui->lock_error =
        ru ? "Код не принят" : (r.error.empty() ? "Recovery failed" : r.error);
    ui->shake = 1.0;
    Scrub(&ui->recovery_input);
    Scrub(&ui->recovery_new_pin);
    Scrub(&ui->recovery_new_confirm);
    ui->recovery_phase = 0;
    return true;
  }
  Scrub(&ui->recovery_input);
  Scrub(&ui->recovery_new_pin);
  Scrub(&ui->recovery_new_confirm);
  Scrub(&ui->lock_password);
  ui->recovery_mode = false;
  ui->recovery_phase = 0;
  ui->f2_streak = 0;
  ui->lock_error.clear();
  ui->locked = false;
  ui->panel = HubHomePanel::None;
  ui->status = ru ? "Пароль сброшен" : "Password reset";
  return true;
}

}  // namespace

double HubHomeDockX(const HubHomeLayout& L, int index) {
  return L.dock_x0 +
         static_cast<double>(index) * (L.dock_icon + L.dock_gap);
}

double HubHomeDockScale(const HubHomeUi& ui, int index) {
  if (ui.hover_dock < 0) return 1.0;
  const int d = std::abs(ui.hover_dock - index);
  if (d == 0) return 1.28;
  if (d == 1) return 1.12;
  if (d == 2) return 1.04;
  return 1.0;
}

HubHomeLayout HubHomeMakeLayout(int width, int height) {
  HubHomeLayout L;
  if (width < 640) width = 960;
  if (height < 480) height = 640;
  L.cx = width / 2.0;
  L.top_bar_h = 36;
  L.clock_y = height * 0.42;
  L.name_y = L.clock_y + 56;
  L.dock_icon = 52;
  L.dock_gap = 22;
  L.dock_pad = 18;
  L.dock_bar_h = 72;
  L.dock_y = height - L.dock_bar_h - 16.0;
  const double icons_w =
      static_cast<double>(HubHomeDock::Count) * L.dock_icon +
      static_cast<double>(static_cast<int>(HubHomeDock::Count) - 1) * L.dock_gap;
  L.dock_bar_w = icons_w + L.dock_pad * 2;
  L.dock_bar_x = L.cx - L.dock_bar_w / 2.0;
  L.dock_x0 = L.dock_bar_x + L.dock_pad;
  L.panel_w = std::min(720.0, width - 48.0);
  L.panel_h = std::min(480.0, height - 140.0);
  L.panel_x = L.cx - L.panel_w / 2.0;
  L.panel_y = L.top_bar_h + 24;
  L.lock_field_y = height * 0.42;
  L.lock_btn_y = L.lock_field_y + 70;
  return L;
}

void HubHomeUiRefresh(HubHomeUi* ui, const std::string& root) {
  if (!ui) return;
  ui->apps.clear();
  ui->installed_packages.clear();
  const fs::path id = fs::path(root) / "data" / "system" / "hub_identity.json";
  if (fs::is_regular_file(id)) {
    try {
      std::ifstream in(id);
      auto j = json::parse(in);
      const auto name = j.value("name", "");
      if (!name.empty()) ui->hub_name = name;
    } catch (...) {
    }
  }
  const fs::path loc = fs::path(root) / "data" / "system" / "locale.json";
  if (fs::is_regular_file(loc)) {
    try {
      std::ifstream in(loc);
      auto j = json::parse(in);
      const auto lang = j.value("lang", "en");
      if (lang == "ru" || lang == "en") ui->lang = lang;
    } catch (...) {
    }
  }
  const fs::path wifi = fs::path(root) / "data" / "system" / "wifi_profiles.json";
  ui->wifi_ssid.clear();
  if (fs::is_regular_file(wifi)) {
    try {
      std::ifstream in(wifi);
      auto j = json::parse(in);
      ui->wifi_ssid = j.value("preferred_ssid", "");
    } catch (...) {
    }
  }
  // Live status via netd (not preferred_ssid alone — that can lie).
  ui->wifi_line = WifiStatusViaNetd(root);
  const fs::path pkgs = fs::path(root) / "data" / "system" / "packages";
  std::unordered_set<std::string> installed_ids;
  std::unordered_set<std::string> hub_ids;
  std::vector<std::string> store_lines;
  std::error_code ec;
  if (fs::is_directory(pkgs, ec)) {
    for (const auto& e : fs::directory_iterator(pkgs, ec)) {
      std::error_code sec;
      if (fs::is_symlink(e.path(), sec)) continue;
      if (!e.is_regular_file()) continue;
      std::string pkg;
      try {
        std::ifstream in(e.path());
        auto j = json::parse(in);
        pkg = j.value("package", e.path().stem().string());
        const auto ver = j.value("version", "");
        ui->apps.push_back(ver.empty() ? pkg : pkg + "  v" + ver);
      } catch (...) {
        pkg = e.path().stem().string();
        ui->apps.push_back(pkg);
      }
      if (!pkg.empty()) {
        installed_ids.insert(pkg);
        ui->installed_packages.push_back(pkg);
      }
      if (ui->apps.size() >= 24) break;
    }
  }
  auto note_store = [&](const std::string& id) {
    if (id.empty() || id.size() > 128 || id.find("..") != std::string::npos) {
      return;
    }
    for (unsigned char c : id) {
      const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                      c == '-' || c == '+';
      if (!ok) return;
    }
    if (installed_ids.count(id) != 0 || hub_ids.count(id) != 0) return;
    const std::string line = std::string("store · ") + id;
    if (std::find(store_lines.begin(), store_lines.end(), line) !=
        store_lines.end()) {
      return;
    }
    store_lines.push_back(line);
  };
  auto note_id_array = [&](const json& arr) {
    if (!arr.is_array()) return;
    for (const auto& p : arr) {
      if (!p.is_object()) continue;
      note_store(p.value("id", ""));
    }
  };

  // Installed registry rows stay. hub_packages not installed → pending.
  // store_packages / wishlist / catalog rows not installed → store · id.
  const fs::path seed = fs::path(root) / "data" / "system" / "domain_seed.json";
  std::error_code seed_ec;
  if (!fs::is_symlink(seed, seed_ec) && fs::is_regular_file(seed)) {
    try {
      std::ifstream in(seed);
      auto j = json::parse(in);
      if (installed_ids.empty()) {
        const auto profile = j.value("seed_profile", "");
        if (!profile.empty() && ui->apps.size() < 12) {
          ui->apps.push_back(std::string("seed · ") + profile);
        }
      }
      if (j.contains("hub_packages") && j["hub_packages"].is_array()) {
        for (const auto& p : j["hub_packages"]) {
          if (!p.is_object()) continue;
          const auto id = p.value("id", "");
          if (!id.empty()) hub_ids.insert(id);
          if (ui->apps.size() >= 12) continue;
          if (id.empty() || installed_ids.count(id) != 0) continue;
          ui->apps.push_back(std::string("pending · ") + id);
        }
      }
      if (j.contains("store_packages")) note_id_array(j["store_packages"]);
    } catch (...) {
    }
  }
  const fs::path wish = fs::path(root) / "data" / "hub-store" / "wishlist.json";
  std::error_code wish_ec;
  if (!fs::is_symlink(wish, wish_ec) && fs::is_regular_file(wish)) {
    try {
      std::ifstream in(wish);
      auto j = json::parse(in);
      if (j.contains("wanted")) note_id_array(j["wanted"]);
    } catch (...) {
    }
  }
  const fs::path index = fs::path(root) / "data" / "hub-store" / "index.json";
  std::error_code idx_ec;
  if (!fs::is_symlink(index, idx_ec) && fs::is_regular_file(index)) {
    try {
      std::ifstream in(index);
      auto j = json::parse(in);
      if (j.contains("packages")) note_id_array(j["packages"]);
    } catch (...) {
    }
  }
  for (const auto& line : store_lines) {
    if (ui->apps.size() >= 12) break;
    ui->apps.push_back(line);
  }

  // Devices: hub role/keys + minted enroll profiles (not live terminals).
  ui->hub_role.clear();
  ui->hub_keys_ok = false;
  ui->enroll_mints.clear();
  {
    const fs::path role_p = fs::path(root) / "data" / "system" / "device_role";
    std::error_code rec;
    if (!fs::is_symlink(role_p, rec) && fs::is_regular_file(role_p, rec)) {
      std::ifstream in(role_p);
      std::string role;
      std::getline(in, role);
      while (!role.empty() &&
             (role.back() == '\n' || role.back() == '\r' || role.back() == ' '))
        role.pop_back();
      if (role.size() <= 64) ui->hub_role = role;
    }
    if (ui->hub_role.empty()) {
      const fs::path ej = fs::path(root) / "data" / "system" / "enroll.json";
      std::error_code eec;
      if (!fs::is_symlink(ej, eec) && fs::is_regular_file(ej, eec)) {
        try {
          std::ifstream in(ej);
          auto j = json::parse(in);
          ui->hub_role = j.value("device_role", "");
        } catch (...) {
        }
      }
    }
    const fs::path pub =
        fs::path(root) / "data" / "hub" / "keys" / "site-hub.pub";
    std::error_code pec;
    if (!fs::is_symlink(pub, pec) && fs::is_regular_file(pub, pec)) {
      const auto sz = fs::file_size(pub, pec);
      if (!pec && sz == 32) ui->hub_keys_ok = true;
    }
    const fs::path enrolls = fs::path(root) / "data" / "hub" / "enrolls";
    std::error_code eec;
    if (fs::is_directory(enrolls, eec)) {
      for (const auto& e : fs::directory_iterator(enrolls, eec)) {
        std::error_code sec;
        if (fs::is_symlink(e.path(), sec)) continue;
        if (!e.is_regular_file()) continue;
        if (e.path().extension() != ".json") continue;
        const std::string base = e.path().filename().string();
        if (base.empty() || base.size() > 128 ||
            base.find("..") != std::string::npos)
          continue;
        HubHomeEnrollMint row;
        row.file = base;
        row.label = base;
        try {
          std::ifstream in(e.path());
          auto j = json::parse(in);
          const auto scope = j.value("scope", "");
          const auto role = j.value("device_role", "");
          const auto exp = j.value("exp", 0LL);
          std::string lab;
          if (!scope.empty()) lab += scope;
          if (!role.empty()) {
            if (!lab.empty()) lab += " · ";
            lab += role;
          }
          if (exp > 0) {
            if (!lab.empty()) lab += " · ";
            lab += "exp " + std::to_string(exp);
          }
          if (!lab.empty()) row.label = lab;
        } catch (...) {
        }
        ui->enroll_mints.push_back(std::move(row));
        if (ui->enroll_mints.size() >= 24) break;
      }
      std::sort(ui->enroll_mints.begin(), ui->enroll_mints.end(),
                [](const HubHomeEnrollMint& a, const HubHomeEnrollMint& b) {
                  return a.file < b.file;
                });
    }
  }

  ui->status.clear();
}

void HubHomeUiRefreshNet(HubHomeUi* ui, const std::string& root) {
  if (!ui) return;
  ui->wifi_line = WifiStatusViaNetd(root);
}

void HubHomeUiInit(HubHomeUi* ui, const std::string& root) {
  if (!ui) return;
  *ui = HubHomeUi{};
  ui->active = true;
  ui->active_app_title = "PLNA OS";
  // Fail closed: claimed Hub always starts locked. Missing owner_pin.json after
  // claim must not leave Store/Launchpad/Devices open (PIN wipe ≠ unlock).
  const bool claimed_hub = IsHubPcBoard(root) && !NeedsHubClaim(root);
  if (claimed_hub || plna::harden::OwnerPinConfigured(root)) {
    ui->locked = true;
    ui->panel = HubHomePanel::Lock;
  }
  HubHomeUiRefresh(ui, root);
  if (claimed_hub && !plna::harden::OwnerPinConfigured(root)) {
    ui->status = "DENIED: owner PIN missing — recovery or factory reset";
  }
}

bool HubHomeUiTick(HubHomeUi* ui) {
  if (!ui || !ui->active) return false;
  if (ui->shake > 0) {
    ui->shake -= 0.15;
    if (ui->shake < 0) ui->shake = 0;
    return true;
  }
  return false;
}

bool HubHomeUiMotion(HubHomeUi* ui, double x, double y, int width, int height) {
  if (!ui || !ui->active || ui->locked) {
    if (ui && ui->hover_dock != -1) {
      ui->hover_dock = -1;
      return true;
    }
    return false;
  }
  const HubHomeLayout L = HubHomeMakeLayout(width, height);
  int hit = -1;
  for (int i = 0; i < static_cast<int>(HubHomeDock::Count); ++i) {
    // Hit-test unscaled slots so magnification does not chase the cursor.
    if (Hit(x, y, HubHomeDockX(L, i), L.dock_y - 12, L.dock_icon,
            L.dock_icon + 24)) {
      hit = i;
      break;
    }
  }
  if (hit == ui->hover_dock) return false;
  ui->hover_dock = hit;
  return true;
}

bool HubHomeUiClick(HubHomeUi* ui, const std::string& root, double x, double y,
                    int width, int height, HubHomeAction* action) {
  if (!ui || !ui->active) return false;
  if (action) *action = HubHomeAction{};
  const HubHomeLayout L = HubHomeMakeLayout(width, height);
  const bool ru = ui->lang == "ru";

  if (ui->locked || ui->panel == HubHomePanel::Lock) {
    if (Hit(x, y, L.cx - 80, L.lock_btn_y, 160, 44)) {
      if (ui->recovery_mode) return AdvanceRecovery(ui, root);
      return TryUnlock(ui, root);
    }
    if (ui->recovery_mode &&
        Hit(x, y, L.cx - 80, L.lock_btn_y + 52, 160, 36)) {
      Scrub(&ui->recovery_input);
      Scrub(&ui->recovery_new_pin);
      Scrub(&ui->recovery_new_confirm);
      ui->recovery_mode = false;
      ui->recovery_phase = 0;
      ui->f2_streak = 0;
      ui->lock_error.clear();
      return true;
    }
    return true;  // swallow clicks while locked (incl. PIN field focus)
  }

  // Launchpad grid: tap an installed package → spawn.
  if (ui->panel == HubHomePanel::Launchpad) {
    const int cols = 4;
    const double cell = 110;
    const double grid_w = cols * cell;
    const double gx0 = L.cx - grid_w / 2.0;
    const double gy0 = L.panel_y + 56;
    for (size_t i = 0; i < ui->installed_packages.size() && i < 16; ++i) {
      const int col = static_cast<int>(i) % cols;
      const int row = static_cast<int>(i) / cols;
      const double ix = gx0 + col * cell;
      const double iy = gy0 + row * cell;
      if (Hit(x, y, ix, iy, cell - 16, cell - 24)) {
        if (action) {
          action->kind = HubHomeActionKind::LaunchPackage;
          action->package = ui->installed_packages[i];
        }
        ui->panel = HubHomePanel::None;
        ui->status = ui->installed_packages[i];
        return true;
      }
    }
    if (!Hit(x, y, L.panel_x, L.panel_y, L.panel_w, L.panel_h) &&
        y < L.dock_y - 8) {
      ui->panel = HubHomePanel::None;
      return true;
    }
  } else if (ui->panel == HubHomePanel::Devices) {
    const double btn_y = L.panel_y + L.panel_h - 56;
    if (Hit(x, y, L.panel_x + 28, btn_y, 220, 40)) {
      if (std::find(ui->installed_packages.begin(), ui->installed_packages.end(),
                    kHubStorePackage) == ui->installed_packages.end()) {
        ui->status = ru ? "Store не установлен — mint в Store недоступен"
                        : "Store not installed — cannot mint";
        return true;
      }
      if (action) {
        action->kind = HubHomeActionKind::LaunchPackage;
        action->package = kHubStorePackage;
      }
      // Title set by shell only after nest_ok + successful spawn.
      ui->status = kHubStorePackage;
      return true;
    }
    if (!Hit(x, y, L.panel_x, L.panel_y, L.panel_w, L.panel_h) &&
        y < L.dock_y - 8) {
      ui->panel = HubHomePanel::None;
      return true;
    }
  }

  for (int i = 0; i < static_cast<int>(HubHomeDock::Count); ++i) {
    const double sc = HubHomeDockScale(*ui, i);
    const double s = L.dock_icon * sc;
    const double dx = HubHomeDockX(L, i) + (L.dock_icon - s) / 2.0;
    const double dy = L.dock_y + (L.dock_icon - s) / 2.0 - (sc - 1.0) * 10.0;
    if (!Hit(x, y, dx, dy, s, s)) continue;
    switch (static_cast<HubHomeDock>(i)) {
      case HubHomeDock::Launchpad:
        HubHomeUiRefresh(ui, root);
        ui->panel = (ui->panel == HubHomePanel::Launchpad)
                        ? HubHomePanel::None
                        : HubHomePanel::Launchpad;
        ui->status = "Launchpad";
        return true;
      case HubHomeDock::Store:
        ui->panel = HubHomePanel::None;
        if (std::find(ui->installed_packages.begin(),
                      ui->installed_packages.end(),
                      kHubStorePackage) == ui->installed_packages.end()) {
          ui->status = ru ? "Store не установлен — поставьте из каталога"
                          : "Store not installed — install from catalog";
          return true;
        }
        if (action) {
          action->kind = HubHomeActionKind::LaunchPackage;
          action->package = kHubStorePackage;
        }
        // Title flips to PLNA Store only after successful spawn (shell).
        ui->status = kHubStorePackage;
        return true;
      case HubHomeDock::Devices:
        HubHomeUiRefresh(ui, root);
        ui->panel = HubHomePanel::Devices;
        ui->status = ru ? "Устройства" : "Devices";
        return true;
      case HubHomeDock::Network:
        ui->panel = HubHomePanel::None;
        if (action) action->kind = HubHomeActionKind::OpenNetworkSettings;
        return true;
      case HubHomeDock::Settings:
        ui->panel = HubHomePanel::None;
        if (action) action->kind = HubHomeActionKind::OpenSettings;
        return true;
      case HubHomeDock::Lock:
        ui->locked = true;
        ui->panel = HubHomePanel::Lock;
        ui->hover_dock = -1;
        Scrub(&ui->lock_password);
        ui->lock_error.clear();
        ui->recovery_mode = false;
        ui->f2_streak = 0;
        ui->active_app_title = "PLNA OS";
        return true;
      default:
        break;
    }
  }
  (void)ru;
  return false;
}

bool HubHomeUiKey(HubHomeUi* ui, const std::string& root, uint32_t linux_code,
                  bool shift, std::string_view text) {
  if (!ui || !ui->active) return false;
  if (linux_code == 58) {  // CapsLock — track even when unlocked
    ui->caps_lock = !ui->caps_lock;
    return true;
  }
  if (!(ui->locked || ui->panel == HubHomePanel::Lock)) {
    if (linux_code == 1 && ui->panel != HubHomePanel::None) {  // Esc
      ui->panel = HubHomePanel::None;
      ui->status.clear();
      return true;
    }
    return false;
  }

  // F2×5 → recovery mode
  if (linux_code == 60 && !ui->recovery_mode) {
    ++ui->f2_streak;
    if (ui->f2_streak >= 5) {
      ui->f2_streak = 0;
      if (!plna::harden::RecoverySecretConfigured(root)) {
        ui->lock_error = ui->lang == "ru" ? "Recovery не настроен"
                                          : "Recovery not configured";
        ui->shake = 1.0;
        return true;
      }
      ui->recovery_mode = true;
      ui->recovery_phase = 0;
      Scrub(&ui->lock_password);
      Scrub(&ui->recovery_input);
      Scrub(&ui->recovery_new_pin);
      Scrub(&ui->recovery_new_confirm);
      ui->lock_error.clear();
    }
    return true;
  }
  if (linux_code != 60) ui->f2_streak = 0;

  if (linux_code == 1) {  // Esc
    if (ui->recovery_mode) {
      Scrub(&ui->recovery_input);
      Scrub(&ui->recovery_new_pin);
      Scrub(&ui->recovery_new_confirm);
      ui->recovery_mode = false;
      ui->recovery_phase = 0;
      ui->lock_error.clear();
      return true;
    }
    return false;
  }

  if (linux_code == 28) {  // Enter
    if (ui->recovery_mode) return AdvanceRecovery(ui, root);
    return TryUnlock(ui, root);
  }
  if (linux_code == 14 || linux_code == 111) {
    if (ui->recovery_mode) {
      if (auto* f = ActiveRecoveryField(ui)) {
        if (!f->empty()) f->pop_back();
      }
    } else if (!ui->lock_password.empty()) {
      ui->lock_password.pop_back();
    }
    ui->lock_error.clear();
    return true;
  }
  if (ui->recovery_mode) {
    auto* f = ActiveRecoveryField(ui);
    const size_t lim = (ui->recovery_phase == 0) ? 40 : kHubPasswordMax;
    const bool ascii = ui->recovery_phase != 0;
    if (f && !text.empty() && AppendUtf8Field(f, text, lim, ascii)) {
      ui->lock_error.clear();
      return true;
    }
    if (f && AppendLockKey(f, linux_code, shift, lim, ui->caps_lock)) {
      ui->lock_error.clear();
      return true;
    }
    return false;
  }
  if (!text.empty() &&
      AppendUtf8Field(&ui->lock_password, text, kHubPasswordMax, true)) {
    ui->lock_error.clear();
    return true;
  }
  if (AppendLockKey(&ui->lock_password, linux_code, shift, kHubPasswordMax,
                    ui->caps_lock)) {
    ui->lock_error.clear();
    return true;
  }
  return false;
}

}
