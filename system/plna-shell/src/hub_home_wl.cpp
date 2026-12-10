#include "hub_home_wl.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <unordered_set>

#include <nlohmann/json.hpp>

#include "plna/harden/owner_pin.hpp"

#include "hub_claim.hpp"
#include "hub_oobe_wl.hpp"
#include "scancode_text.hpp"

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace plna::shell {
namespace {

void Scrub(std::string* s) {
  if (!s || s->empty())
    return;
  explicit_bzero(s->data(), s->size());
  s->clear();
}

bool Hit(double x, double y, double bx, double by, double w, double h) {
  return x >= bx && x <= bx + w && y >= by && y <= by + h;
}

bool AppendLockKey(std::string* field, uint32_t linux_code, bool shift, size_t max_len, bool caps) {
  return AppendUsQwerty(field, linux_code, shift, max_len, caps);
}

std::string* ActiveRecoveryField(HubHomeUi* ui) {
  if (!ui || !ui->recovery_mode)
    return nullptr;
  if (ui->recovery_phase == 0) {
    if (ui->recovery_share_inputs.size() < 3)
      ui->recovery_share_inputs.resize(3);
    if (ui->recovery_share_slot < 0 || ui->recovery_share_slot > 2) {
      ui->recovery_share_slot = 0;
    }
    return &ui->recovery_share_inputs[static_cast<size_t>(ui->recovery_share_slot)];
  }
  if (ui->recovery_phase == 1)
    return &ui->recovery_new_pin;
  return &ui->recovery_new_confirm;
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
  ui->panel_closing = false;
  ui->panel_alpha = 0.0;
  ui->f2_streak = 0;
  return true;
}

bool AdvanceRecovery(HubHomeUi* ui, const std::string& root) {
  const bool ru = ui->lang == "ru";
  if (ui->recovery_share_inputs.size() < 3)
    ui->recovery_share_inputs.resize(3);
  if (ui->recovery_phase == 0) {
    auto& cur = ui->recovery_share_inputs[static_cast<size_t>(ui->recovery_share_slot)];
    uint8_t idx = 0;
    std::string body;
    auto pr = plna::harden::ParseRecoveryShare(cur, &idx, &body);
    Scrub(&body);
    if (!pr.ok) {
      ui->lock_error = ru ? "Кусок неверный" : (pr.error.empty() ? "Bad share" : pr.error);
      ui->shake = 1.0;
      return true;
    }
    for (int i = 0; i < ui->recovery_share_slot; ++i) {
      uint8_t oidx = 0;
      std::string obody;
      auto op = plna::harden::ParseRecoveryShare(
          ui->recovery_share_inputs[static_cast<size_t>(i)], &oidx, &obody);
      Scrub(&obody);
      if (op.ok && oidx == idx) {
        ui->lock_error = ru ? "Куски с одним номером" : "Duplicate share index";
        ui->shake = 1.0;
        return true;
      }
    }
    if (ui->recovery_share_slot < 2) {
      ++ui->recovery_share_slot;
      ui->lock_error.clear();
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
    ui->lock_error = ru ? "Пароли не совпали — начните снова" : "Mismatch — start over";
    ui->shake = 1.0;
    Scrub(&ui->recovery_new_pin);
    Scrub(&ui->recovery_new_confirm);
    ui->recovery_phase = 1;
    return true;
  }
  auto r = plna::harden::RecoverOwnerPinFromShares(
      root, ui->recovery_share_inputs, ui->recovery_new_pin);
  if (!r.ok) {
    ui->lock_error = ru ? "Куски не приняты" : (r.error.empty() ? "Recovery failed" : r.error);
    ui->shake = 1.0;
    for (auto& s : ui->recovery_share_inputs)
      Scrub(&s);
    Scrub(&ui->recovery_new_pin);
    Scrub(&ui->recovery_new_confirm);
    ui->recovery_share_slot = 0;
    ui->recovery_phase = 0;
    return true;
  }
  for (auto& s : ui->recovery_share_inputs)
    Scrub(&s);
  Scrub(&ui->recovery_new_pin);
  Scrub(&ui->recovery_new_confirm);
  Scrub(&ui->lock_password);
  std::vector<std::string> fresh;
  auto mint = plna::harden::MintRecoveryShares(root, &fresh);
  ui->recovery_mode = false;
  ui->recovery_phase = 0;
  ui->recovery_share_slot = 0;
  ui->f2_streak = 0;
  ui->lock_error.clear();
  if (mint.ok && fresh.size() == static_cast<size_t>(plna::harden::kRecoveryShareCount)) {
    for (auto& s : ui->recovery_shares)
      Scrub(&s);
    ui->recovery_shares = std::move(fresh);
    ui->recovery_view_index = 0;
    ui->recovery_seen_mask = 1u;
    ui->recovery_reissue = true;
    ui->locked = true;
    ui->status = ru ? "Новые куски — сохраните" : "Save new recovery shares";
  } else {
    // Fail closed: PIN reset but remint failed — stay locked until remint works.
    for (auto& s : fresh)
      Scrub(&s);
    ui->locked = true;
    ui->recovery_reissue = false;
    ui->lock_error = ru ? "Пароль сброшен, но куски не созданы — F2×5 снова"
                        : "PIN reset; remint failed — F2×5 again";
    ui->status = ui->lock_error;
  }
  return true;
}

}  // namespace

double HubHomeDockX(const HubHomeLayout& L, int index) {
  return L.dock_x0 + static_cast<double>(index) * (L.dock_icon + L.dock_gap);
}

double HubHomeDockScale(const HubHomeUi& ui, int index) {
  if (ui.hover_dock_f < -0.5)
    return 1.0;
  const double d = std::abs(ui.hover_dock_f - static_cast<double>(index));
  if (d >= 2.6)
    return 1.0;
  const double t = std::max(0.0, 1.0 - d / 2.6);
  return 1.0 + 0.28 * t * t;
}

const char* HubHomeDockLabel(HubHomeDock kind, bool ru) {
  switch (kind) {
    case HubHomeDock::Launchpad:
      return ru ? "Программы" : "Launchpad";
    case HubHomeDock::Store:
      return ru ? "Магазин" : "Store";
    case HubHomeDock::Devices:
      return ru ? "Устройства" : "Devices";
    case HubHomeDock::Network:
      return ru ? "Сеть" : "Network";
    case HubHomeDock::Settings:
      return ru ? "Настройки" : "Settings";
    case HubHomeDock::Lock:
      return ru ? "Блок" : "Lock";
    default:
      return "";
  }
}

void HubHomeRequestPanel(HubHomeUi* ui, HubHomePanel panel) {
  if (!ui)
    return;
  if (panel == HubHomePanel::None) {
    if (ui->panel == HubHomePanel::None || ui->panel == HubHomePanel::Lock) {
      ui->panel = HubHomePanel::None;
      ui->panel_closing = false;
      ui->panel_alpha = 0.0;
      return;
    }
    ui->panel_closing = true;
    return;
  }
  ui->panel = panel;
  ui->panel_closing = false;
  if (ui->panel_alpha < 0.05)
    ui->panel_alpha = 0.05;
}

HubHomeLayout HubHomeMakeLayout(int width, int height) {
  HubHomeLayout L;
  if (width < 640)
    width = 960;
  if (height < 480)
    height = 640;
  L.cx = width / 2.0;
  L.top_bar_h = 36;
  L.clock_y = height * 0.36;
  L.name_y = L.clock_y + 58;
  L.sub_y = L.name_y + 34;
  L.dock_icon = 52;
  L.dock_gap = 22;
  L.dock_pad = 18;
  L.dock_bar_h = 72;
  L.dock_y = height - L.dock_bar_h - 16.0;
  const double icons_w = static_cast<double>(HubHomeDock::Count) * L.dock_icon +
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

namespace {

std::string ShortPackageLabel(const std::string& pkg) {
  if (pkg == kHubStorePackage)
    return "Store";
  const auto pos = pkg.rfind('.');
  if (pos != std::string::npos && pos + 1 < pkg.size()) {
    return pkg.substr(pos + 1);
  }
  return pkg;
}

std::string InitialsFromLabel(const std::string& label) {
  std::string out;
  bool word = true;
  for (unsigned char c : label) {
    if (c == ' ' || c == '-' || c == '_' || c == '.') {
      word = true;
      continue;
    }
    if (word && std::isalnum(c)) {
      out.push_back(static_cast<char>(std::toupper(c)));
      word = false;
      if (out.size() >= 2)
        break;
    }
  }
  if (out.empty() && !label.empty()) {
    out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(label[0]))));
  }
  return out.empty() ? "?" : out;
}

std::string FriendlyPackageLabel(const json& j, const std::string& pkg) {
  for (const char* key : {"title", "name", "display_name"}) {
    if (!j.contains(key) || !j[key].is_string())
      continue;
    const auto v = j[key].get<std::string>();
    if (v.empty() || v == pkg)
      continue;
    if (v.size() > 48)
      return v.substr(0, 46) + "…";
    return v;
  }
  if (pkg == kHubStorePackage)
    return "Store";
  return ShortPackageLabel(pkg);
}

}  // namespace

void HubHomeUiRefresh(HubHomeUi* ui, const std::string& root) {
  if (!ui)
    return;
  ui->apps.clear();
  ui->installed_packages.clear();
  ui->launch_items.clear();
  const fs::path id = fs::path(root) / "data" / "system" / "hub_identity.json";
  if (fs::is_regular_file(id)) {
    try {
      std::ifstream in(id);
      auto j = json::parse(in);
      const auto name = j.value("name", "");
      if (!name.empty())
        ui->hub_name = name;
    } catch (...) {
    }
  }
  const fs::path loc = fs::path(root) / "data" / "system" / "locale.json";
  if (fs::is_regular_file(loc)) {
    try {
      std::ifstream in(loc);
      auto j = json::parse(in);
      const auto lang = j.value("lang", "en");
      if (lang == "ru" || lang == "en")
        ui->lang = lang;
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
      if (fs::is_symlink(e.path(), sec))
        continue;
      if (!e.is_regular_file())
        continue;
      std::string pkg;
      std::string label;
      try {
        std::ifstream in(e.path());
        auto j = json::parse(in);
        pkg = j.value("package", e.path().stem().string());
        label = FriendlyPackageLabel(j, pkg);
        const auto ver = j.value("version", "");
        ui->apps.push_back(ver.empty() ? pkg : pkg + "  v" + ver);
      } catch (...) {
        pkg = e.path().stem().string();
        label = ShortPackageLabel(pkg);
        ui->apps.push_back(pkg);
      }
      if (!pkg.empty()) {
        installed_ids.insert(pkg);
        ui->installed_packages.push_back(pkg);
        HubHomeLaunchItem item;
        item.package = pkg;
        item.label = label.empty() ? ShortPackageLabel(pkg) : label;
        item.initials = InitialsFromLabel(item.label);
        ui->launch_items.push_back(std::move(item));
      }
      if (ui->apps.size() >= 24)
        break;
    }
  }
  auto note_store = [&](const std::string& id) {
    if (id.empty() || id.size() > 128 || id.find("..") != std::string::npos) {
      return;
    }
    for (unsigned char c : id) {
      const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                      c == '.' || c == '_' || c == '-' || c == '+';
      if (!ok)
        return;
    }
    if (installed_ids.count(id) != 0 || hub_ids.count(id) != 0)
      return;
    const std::string line = std::string("store · ") + id;
    if (std::find(store_lines.begin(), store_lines.end(), line) != store_lines.end()) {
      return;
    }
    store_lines.push_back(line);
  };
  auto note_id_array = [&](const json& arr) {
    if (!arr.is_array())
      return;
    for (const auto& p : arr) {
      if (!p.is_object())
        continue;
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
          if (!p.is_object())
            continue;
          const auto id = p.value("id", "");
          if (!id.empty())
            hub_ids.insert(id);
          if (ui->apps.size() >= 12)
            continue;
          if (id.empty() || installed_ids.count(id) != 0)
            continue;
          ui->apps.push_back(std::string("pending · ") + id);
        }
      }
      if (j.contains("store_packages"))
        note_id_array(j["store_packages"]);
    } catch (...) {
    }
  }
  const fs::path wish = fs::path(root) / "data" / "hub-store" / "wishlist.json";
  std::error_code wish_ec;
  if (!fs::is_symlink(wish, wish_ec) && fs::is_regular_file(wish)) {
    try {
      std::ifstream in(wish);
      auto j = json::parse(in);
      if (j.contains("wanted"))
        note_id_array(j["wanted"]);
    } catch (...) {
    }
  }
  const fs::path index = fs::path(root) / "data" / "hub-store" / "index.json";
  std::error_code idx_ec;
  if (!fs::is_symlink(index, idx_ec) && fs::is_regular_file(index)) {
    try {
      std::ifstream in(index);
      auto j = json::parse(in);
      if (j.contains("packages"))
        note_id_array(j["packages"]);
    } catch (...) {
    }
  }
  for (const auto& line : store_lines) {
    if (ui->apps.size() >= 12)
      break;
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
      while (!role.empty() && (role.back() == '\n' || role.back() == '\r' || role.back() == ' '))
        role.pop_back();
      if (role.size() <= 64)
        ui->hub_role = role;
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
    const fs::path pub = fs::path(root) / "data" / "hub" / "keys" / "site-hub.pub";
    std::error_code pec;
    if (!fs::is_symlink(pub, pec) && fs::is_regular_file(pub, pec)) {
      const auto sz = fs::file_size(pub, pec);
      if (!pec && sz == 32)
        ui->hub_keys_ok = true;
    }
    const fs::path enrolls = fs::path(root) / "data" / "hub" / "enrolls";
    std::error_code eec;
    if (fs::is_directory(enrolls, eec)) {
      for (const auto& e : fs::directory_iterator(enrolls, eec)) {
        std::error_code sec;
        if (fs::is_symlink(e.path(), sec))
          continue;
        if (!e.is_regular_file())
          continue;
        if (e.path().extension() != ".json")
          continue;
        const std::string base = e.path().filename().string();
        if (base.empty() || base.size() > 128 || base.find("..") != std::string::npos)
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
          if (!scope.empty())
            lab += scope;
          if (!role.empty()) {
            if (!lab.empty())
              lab += " · ";
            lab += role;
          }
          if (exp > 0) {
            if (!lab.empty())
              lab += " · ";
            lab += "exp " + std::to_string(exp);
          }
          if (!lab.empty())
            row.label = lab;
        } catch (...) {
        }
        ui->enroll_mints.push_back(std::move(row));
        if (ui->enroll_mints.size() >= 24)
          break;
      }
      std::sort(
          ui->enroll_mints.begin(),
          ui->enroll_mints.end(),
          [](const HubHomeEnrollMint& a, const HubHomeEnrollMint& b) { return a.file < b.file; });
    }
  }

  ui->status.clear();
}

void HubHomeUiRefreshNet(HubHomeUi* ui, const std::string& root) {
  if (!ui)
    return;
  ui->wifi_line = WifiStatusViaNetd(root);
}

void HubHomeUiInit(HubHomeUi* ui, const std::string& root) {
  if (!ui)
    return;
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
  if (!ui || !ui->active)
    return false;
  bool dirty = false;
  if (ui->shake > 0) {
    ui->shake -= 0.15;
    if (ui->shake < 0)
      ui->shake = 0;
    dirty = true;
  }

  const double hover_target =
      (ui->locked || ui->hover_dock < 0) ? -1.0 : static_cast<double>(ui->hover_dock);
  const double hover_prev = ui->hover_dock_f;
  ui->hover_dock_f += (hover_target - ui->hover_dock_f) * 0.28;
  if (std::abs(ui->hover_dock_f - hover_target) < 0.02) {
    ui->hover_dock_f = hover_target;
  }
  if (std::abs(ui->hover_dock_f - hover_prev) > 0.001)
    dirty = true;

  const double alpha_target =
      (ui->panel != HubHomePanel::None && ui->panel != HubHomePanel::Lock && !ui->panel_closing)
          ? 1.0
          : 0.0;
  const double alpha_prev = ui->panel_alpha;
  ui->panel_alpha += (alpha_target - ui->panel_alpha) * 0.22;
  if (std::abs(ui->panel_alpha - alpha_target) < 0.02) {
    ui->panel_alpha = alpha_target;
  }
  if (ui->panel_closing && ui->panel_alpha <= 0.02) {
    ui->panel = HubHomePanel::None;
    ui->panel_closing = false;
    ui->panel_alpha = 0.0;
    dirty = true;
  } else if (std::abs(ui->panel_alpha - alpha_prev) > 0.001) {
    dirty = true;
  }
  return dirty;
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
    if (Hit(x, y, HubHomeDockX(L, i), L.dock_y - 12, L.dock_icon, L.dock_icon + 24)) {
      hit = i;
      break;
    }
  }
  if (hit == ui->hover_dock)
    return false;
  ui->hover_dock = hit;
  return true;
}

bool HubHomeUiClick(HubHomeUi* ui,
                    const std::string& root,
                    double x,
                    double y,
                    int width,
                    int height,
                    HubHomeAction* action) {
  if (!ui || !ui->active)
    return false;
  if (action)
    *action = HubHomeAction{};
  const HubHomeLayout L = HubHomeMakeLayout(width, height);
  const bool ru = ui->lang == "ru";

  if (ui->locked || ui->panel == HubHomePanel::Lock) {
    if (ui->recovery_reissue) {
      const int n = static_cast<int>(ui->recovery_shares.size());
      // Prev
      if (Hit(x, y, L.cx - 170, L.lock_btn_y, 140, 40) && n > 0) {
        if (ui->recovery_view_index > 0) {
          --ui->recovery_view_index;
          ui->recovery_seen_mask |= static_cast<uint8_t>(1u << ui->recovery_view_index);
        }
        return true;
      }
      // Next / Saved all
      if (Hit(x, y, L.cx + 30, L.lock_btn_y, 160, 40) && n > 0) {
        if (ui->recovery_view_index + 1 < n) {
          ++ui->recovery_view_index;
          ui->recovery_seen_mask |= static_cast<uint8_t>(1u << ui->recovery_view_index);
          return true;
        }
        const uint8_t need = static_cast<uint8_t>((1u << n) - 1u);
        if ((ui->recovery_seen_mask & need) != need) {
          ui->lock_error = ru ? "Пролистайте все 5 кусков" : "View all 5 shares first";
          ui->shake = 1.0;
          return true;
        }
        for (auto& s : ui->recovery_shares)
          Scrub(&s);
        ui->recovery_shares.clear();
        ui->recovery_reissue = false;
        ui->recovery_view_index = 0;
        ui->recovery_seen_mask = 0;
        ui->locked = false;
        ui->panel = HubHomePanel::None;
        ui->lock_error.clear();
        ui->status = ru ? "Пароль сброшен" : "Password reset";
        return true;
      }
      return true;
    }
    if (Hit(x, y, L.cx - 80, L.lock_btn_y, 160, 44)) {
      if (ui->recovery_mode)
        return AdvanceRecovery(ui, root);
      return TryUnlock(ui, root);
    }
    if (ui->recovery_mode && Hit(x, y, L.cx - 80, L.lock_btn_y + 52, 160, 36)) {
      for (auto& s : ui->recovery_share_inputs)
        Scrub(&s);
      Scrub(&ui->recovery_new_pin);
      Scrub(&ui->recovery_new_confirm);
      ui->recovery_mode = false;
      ui->recovery_phase = 0;
      ui->recovery_share_slot = 0;
      ui->f2_streak = 0;
      ui->lock_error.clear();
      return true;
    }
    return true;  // swallow clicks while locked (incl. PIN field focus)
  }

  // Launchpad grid: tap an installed package → spawn.
  if (ui->panel == HubHomePanel::Launchpad && !ui->panel_closing) {
    const double close_x = L.panel_x + L.panel_w - 108;
    const double close_y = L.panel_y + 12;
    if (Hit(x, y, close_x, close_y, 88, 32)) {
      HubHomeRequestPanel(ui, HubHomePanel::None);
      return true;
    }
    const int cols = 4;
    const double cell = 110;
    const double grid_w = cols * cell;
    const double gx0 = L.cx - grid_w / 2.0;
    const double gy0 = L.panel_y + 56;
    const size_t n = std::min(ui->launch_items.size(), size_t{16});
    for (size_t i = 0; i < n; ++i) {
      const int col = static_cast<int>(i) % cols;
      const int row = static_cast<int>(i) / cols;
      const double ix = gx0 + col * cell;
      const double iy = gy0 + row * cell;
      if (Hit(x, y, ix, iy, cell - 16, cell - 24)) {
        if (action) {
          action->kind = HubHomeActionKind::LaunchPackage;
          action->package = ui->launch_items[i].package;
        }
        HubHomeRequestPanel(ui, HubHomePanel::None);
        ui->status = ui->launch_items[i].label;
        return true;
      }
    }
    if (!Hit(x, y, L.panel_x, L.panel_y, L.panel_w, L.panel_h) && y < L.dock_y - 8) {
      HubHomeRequestPanel(ui, HubHomePanel::None);
      return true;
    }
  } else if (ui->panel == HubHomePanel::Devices && !ui->panel_closing) {
    const double close_x = L.panel_x + L.panel_w - 108;
    const double close_y = L.panel_y + 12;
    if (Hit(x, y, close_x, close_y, 88, 32)) {
      HubHomeRequestPanel(ui, HubHomePanel::None);
      return true;
    }
    const double btn_y = L.panel_y + L.panel_h - 56;
    if (Hit(x, y, L.panel_x + 28, btn_y, 220, 40)) {
      if (std::find(ui->installed_packages.begin(),
                    ui->installed_packages.end(),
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
    if (!Hit(x, y, L.panel_x, L.panel_y, L.panel_w, L.panel_h) && y < L.dock_y - 8) {
      HubHomeRequestPanel(ui, HubHomePanel::None);
      return true;
    }
  }

  for (int i = 0; i < static_cast<int>(HubHomeDock::Count); ++i) {
    // Unscaled slots — same as motion (no magnification chase).
    if (!Hit(x, y, HubHomeDockX(L, i), L.dock_y - 12, L.dock_icon, L.dock_icon + 24)) {
      continue;
    }
    switch (static_cast<HubHomeDock>(i)) {
      case HubHomeDock::Launchpad:
        HubHomeUiRefresh(ui, root);
        if (ui->panel == HubHomePanel::Launchpad && !ui->panel_closing) {
          HubHomeRequestPanel(ui, HubHomePanel::None);
        } else {
          HubHomeRequestPanel(ui, HubHomePanel::Launchpad);
        }
        ui->status = HubHomeDockLabel(HubHomeDock::Launchpad, ru);
        return true;
      case HubHomeDock::Store:
        HubHomeRequestPanel(ui, HubHomePanel::None);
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
        if (ui->panel == HubHomePanel::Devices && !ui->panel_closing) {
          HubHomeRequestPanel(ui, HubHomePanel::None);
        } else {
          HubHomeRequestPanel(ui, HubHomePanel::Devices);
        }
        ui->status = HubHomeDockLabel(HubHomeDock::Devices, ru);
        return true;
      case HubHomeDock::Network:
        HubHomeRequestPanel(ui, HubHomePanel::None);
        if (action)
          action->kind = HubHomeActionKind::OpenNetworkSettings;
        return true;
      case HubHomeDock::Settings:
        HubHomeRequestPanel(ui, HubHomePanel::None);
        if (action)
          action->kind = HubHomeActionKind::OpenSettings;
        return true;
      case HubHomeDock::Lock:
        ui->locked = true;
        ui->panel = HubHomePanel::Lock;
        ui->panel_closing = false;
        ui->panel_alpha = 0.0;
        ui->hover_dock = -1;
        ui->hover_dock_f = -1.0;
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
  return false;
}

bool HubHomeUiKey(HubHomeUi* ui,
                  const std::string& root,
                  uint32_t linux_code,
                  bool shift,
                  std::string_view text) {
  if (!ui || !ui->active)
    return false;
  if (linux_code == 58) {  // CapsLock — track even when unlocked
    ui->caps_lock = !ui->caps_lock;
    return true;
  }
  if (!(ui->locked || ui->panel == HubHomePanel::Lock)) {
    if (linux_code == 1 && ui->panel != HubHomePanel::None && !ui->panel_closing) {  // Esc
      HubHomeRequestPanel(ui, HubHomePanel::None);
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
        ui->lock_error = ui->lang == "ru" ? "Recovery не настроен" : "Recovery not configured";
        ui->shake = 1.0;
        return true;
      }
      ui->recovery_mode = true;
      ui->recovery_phase = 0;
      ui->recovery_share_slot = 0;
      Scrub(&ui->lock_password);
      ui->recovery_share_inputs.assign(3, {});
      Scrub(&ui->recovery_new_pin);
      Scrub(&ui->recovery_new_confirm);
      ui->lock_error.clear();
    }
    return true;
  }
  if (linux_code != 60)
    ui->f2_streak = 0;

  if (linux_code == 1) {  // Esc
    if (ui->recovery_reissue)
      return true;  // must save new shares
    if (ui->recovery_mode) {
      for (auto& s : ui->recovery_share_inputs)
        Scrub(&s);
      Scrub(&ui->recovery_new_pin);
      Scrub(&ui->recovery_new_confirm);
      ui->recovery_mode = false;
      ui->recovery_phase = 0;
      ui->recovery_share_slot = 0;
      ui->lock_error.clear();
      return true;
    }
    return false;
  }

  if (linux_code == 28) {  // Enter
    if (ui->recovery_reissue) {
      // Same as Next / Saved all click.
      const int n = static_cast<int>(ui->recovery_shares.size());
      const bool ru = ui->lang == "ru";
      if (n <= 0)
        return true;
      if (ui->recovery_view_index + 1 < n) {
        ++ui->recovery_view_index;
        ui->recovery_seen_mask |= static_cast<uint8_t>(1u << ui->recovery_view_index);
        return true;
      }
      const uint8_t need = static_cast<uint8_t>((1u << n) - 1u);
      if ((ui->recovery_seen_mask & need) != need) {
        ui->lock_error = ru ? "Пролистайте все 5 кусков" : "View all 5 shares first";
        ui->shake = 1.0;
        return true;
      }
      for (auto& s : ui->recovery_shares)
        Scrub(&s);
      ui->recovery_shares.clear();
      ui->recovery_reissue = false;
      ui->recovery_view_index = 0;
      ui->recovery_seen_mask = 0;
      ui->locked = false;
      ui->panel = HubHomePanel::None;
      ui->lock_error.clear();
      ui->status = ru ? "Пароль сброшен" : "Password reset";
      return true;
    }
    if (ui->recovery_mode)
      return AdvanceRecovery(ui, root);
    return TryUnlock(ui, root);
  }
  if (linux_code == 14 || linux_code == 111) {
    if (ui->recovery_mode) {
      if (auto* f = ActiveRecoveryField(ui)) {
        if (!f->empty())
          f->pop_back();
      }
    } else if (!ui->lock_password.empty()) {
      ui->lock_password.pop_back();
    }
    ui->lock_error.clear();
    return true;
  }
  if (ui->recovery_mode) {
    auto* f = ActiveRecoveryField(ui);
    const size_t lim = (ui->recovery_phase == 0) ? 72 : kHubPasswordMax;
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
  if (!text.empty() && AppendUtf8Field(&ui->lock_password, text, kHubPasswordMax, true)) {
    ui->lock_error.clear();
    return true;
  }
  if (AppendLockKey(&ui->lock_password, linux_code, shift, kHubPasswordMax, ui->caps_lock)) {
    ui->lock_error.clear();
    return true;
  }
  return false;
}

}  // namespace plna::shell
