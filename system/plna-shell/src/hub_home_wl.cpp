#include "hub_home_wl.hpp"

#include "hub_oobe_wl.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>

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
                   size_t max_len) {
  if (!field || field->size() >= max_len) return false;
  char ch = 0;
  if (linux_code >= 2 && linux_code <= 10) {
    const char* dig = shift ? "!@#$%^&*(" : "123456789";
    ch = dig[linux_code - 2];
  } else if (linux_code == 11) {
    ch = shift ? ')' : '0';
  } else if (linux_code >= 16 && linux_code <= 25) {
    const char* row = "qwertyuiop";
    ch = row[linux_code - 16];
    if (shift) ch = static_cast<char>(ch - 'a' + 'A');
  } else if (linux_code >= 30 && linux_code <= 38) {
    const char* row = "asdfghjkl";
    ch = row[linux_code - 30];
    if (shift) ch = static_cast<char>(ch - 'a' + 'A');
  } else if (linux_code >= 44 && linux_code <= 50) {
    const char* row = "zxcvbnm";
    ch = row[linux_code - 44];
    if (shift) ch = static_cast<char>(ch - 'a' + 'A');
  } else if (linux_code == 12) {
    ch = shift ? '_' : '-';
  } else if (linux_code == 13) {
    ch = shift ? '+' : '=';
  } else if (linux_code == 39) {
    ch = shift ? ':' : ';';
  } else if (linux_code == 40) {
    ch = shift ? '"' : '\'';
  } else if (linux_code == 51) {
    ch = shift ? '<' : ',';
  } else if (linux_code == 52) {
    ch = shift ? '>' : '.';
  } else if (linux_code == 53) {
    ch = shift ? '?' : '/';
  } else if (linux_code == 57) {
    ch = ' ';
  }
  if (!ch) return false;
  *field += ch;
  return true;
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
    ui->lock_error = ru ? "Неверный пароль" : "Wrong password";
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
    ui->lock_error = ru ? "Пароли не совпали" : "Passwords do not match";
    ui->shake = 1.0;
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

HubHomeLayout HubHomeMakeLayout(int width, int height) {
  HubHomeLayout L;
  if (width < 640) width = 960;
  if (height < 480) height = 640;
  L.cx = width / 2.0;
  L.clock_y = height * 0.42;
  L.name_y = L.clock_y + 56;
  L.dock_y = height - 88.0;
  const double dock_w =
      static_cast<double>(HubHomeDock::Count) * L.dock_icon +
      static_cast<double>(static_cast<int>(HubHomeDock::Count) - 1) * L.dock_gap;
  L.dock_x0 = L.cx - dock_w / 2.0;
  L.panel_w = std::min(440.0, width - 80.0);
  L.panel_h = 300;
  L.panel_x = L.cx - L.panel_w / 2.0;
  L.panel_y = height * 0.22;
  L.lock_field_y = L.panel_y + 110;
  L.lock_btn_y = L.lock_field_y + 70;
  return L;
}

void HubHomeUiRefresh(HubHomeUi* ui, const std::string& root) {
  if (!ui) return;
  ui->apps.clear();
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
  const fs::path pkgs = fs::path(root) / "data" / "system" / "packages";
  std::error_code ec;
  if (fs::is_directory(pkgs, ec)) {
    for (const auto& e : fs::directory_iterator(pkgs, ec)) {
      if (!e.is_regular_file()) continue;
      try {
        std::ifstream in(e.path());
        auto j = json::parse(in);
        const auto pkg = j.value("package", e.path().stem().string());
        const auto ver = j.value("version", "");
        ui->apps.push_back(ver.empty() ? pkg : pkg + "  v" + ver);
      } catch (...) {
        ui->apps.push_back(e.path().filename().string());
      }
      if (ui->apps.size() >= 12) break;
    }
  }
  ui->status = "Home";
}

void HubHomeUiInit(HubHomeUi* ui, const std::string& root) {
  if (!ui) return;
  *ui = HubHomeUi{};
  ui->active = true;
  HubHomeUiRefresh(ui, root);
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

bool HubHomeUiClick(HubHomeUi* ui, const std::string& root, double x, double y,
                    int width, int height, bool* open_settings) {
  if (!ui || !ui->active) return false;
  if (open_settings) *open_settings = false;
  const HubHomeLayout L = HubHomeMakeLayout(width, height);
  const bool ru = ui->lang == "ru";

  if (ui->locked || ui->panel == HubHomePanel::Lock) {
    const double field_w = 320;
    const double field_x = L.cx - field_w / 2.0;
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
    if (Hit(x, y, field_x, L.lock_field_y, field_w, 44)) {
      return true;
    }
    return true;  // swallow clicks while locked
  }

  if (ui->panel != HubHomePanel::None) {
    if (!Hit(x, y, L.panel_x, L.panel_y, L.panel_w, L.panel_h) &&
        y < L.dock_y - 8) {
      ui->panel = HubHomePanel::None;
      return true;
    }
  }

  for (int i = 0; i < static_cast<int>(HubHomeDock::Count); ++i) {
    const double dx = HubHomeDockX(L, i);
    if (!Hit(x, y, dx, L.dock_y, L.dock_icon, L.dock_icon)) continue;
    switch (static_cast<HubHomeDock>(i)) {
      case HubHomeDock::Apps:
        ui->panel = HubHomePanel::Apps;
        HubHomeUiRefresh(ui, root);
        return true;
      case HubHomeDock::Devices:
        ui->panel = HubHomePanel::Devices;
        return true;
      case HubHomeDock::Network:
        ui->panel = HubHomePanel::Network;
        HubHomeUiRefresh(ui, root);
        return true;
      case HubHomeDock::Settings:
        ui->panel = HubHomePanel::None;
        if (open_settings) *open_settings = true;
        return true;
      case HubHomeDock::Lock:
        ui->locked = true;
        ui->panel = HubHomePanel::Lock;
        Scrub(&ui->lock_password);
        ui->lock_error.clear();
        ui->recovery_mode = false;
        ui->f2_streak = 0;
        return true;
      default:
        break;
    }
  }
  (void)ru;
  return false;
}

bool HubHomeUiKey(HubHomeUi* ui, const std::string& root, uint32_t linux_code,
                  bool shift) {
  if (!ui || !ui->active) return false;
  if (!(ui->locked || ui->panel == HubHomePanel::Lock)) {
    if (linux_code == 1 && ui->panel != HubHomePanel::None) {  // Esc
      ui->panel = HubHomePanel::None;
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
    if (f && AppendLockKey(f, linux_code, shift, lim)) {
      ui->lock_error.clear();
      return true;
    }
    return false;
  }
  if (AppendLockKey(&ui->lock_password, linux_code, shift, kHubPasswordMax)) {
    ui->lock_error.clear();
    return true;
  }
  return false;
}

}
