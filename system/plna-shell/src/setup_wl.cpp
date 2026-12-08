#include "setup_wl.hpp"

#include "hub_claim.hpp"
#include "scancode_text.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <span>
#include <sstream>

#include <nlohmann/json.hpp>

#include "plna/crypto/hash.hpp"
#include "plna/harden/owner_pin.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/ipc/client.hpp"
#include "plna/ipc/frame.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace plna::shell {
namespace {

constexpr int kSideW = 268;
constexpr int kNavY0 = 218;
constexpr int kNavH = 42;
constexpr int kNavGap = 4;
constexpr int kContentX0 = 348;
constexpr int kSearchX = 64;
constexpr int kSearchY = 168;
constexpr int kSearchH = 34;

void Scrub(std::string* s) {
  if (!s || s->empty()) return;
  explicit_bzero(s->data(), s->size());
  s->clear();
}

bool Hit(double x, double y, double bx, double by, double w, double h) {
  return x >= bx && x <= bx + w && y >= by && y <= by + h;
}

int NavY(int i) { return kNavY0 + i * (kNavH + kNavGap); }

void SyncThemeIndex(SetupUi* ui, const std::string& root) {
  auto ids = ListThemeIds(root);
  ui->theme_index = 0;
  for (size_t i = 0; i < ids.size(); ++i) {
    if (ids[i] == ui->prefs.theme) {
      ui->theme_index = static_cast<int>(i);
      return;
    }
  }
}

bool AppendSetupSecret(std::string* field, uint32_t linux_code, bool shift,
                       bool caps = false) {
  return AppendUsQwerty(field, linux_code, shift, 32, caps);
}

std::string LoadHubName(const std::string& root) {
  for (const char* rel : {"data/system/hub_identity.json",
                          "data/system/enroll.json"}) {
    const fs::path p = fs::path(root) / rel;
    if (!fs::is_regular_file(p)) continue;
    try {
      std::ifstream in(p);
      auto j = json::parse(in);
      if (j.contains("hub_name") && j["hub_name"].is_string()) {
        return j["hub_name"].get<std::string>();
      }
      if (j.contains("name") && j["name"].is_string()) {
        return j["name"].get<std::string>();
      }
      if (j.contains("site") && j["site"].is_string()) {
        return j["site"].get<std::string>();
      }
    } catch (...) {
    }
  }
  return "PLNA Hub";
}

std::string HubPubkeyFingerprint(const std::string& root) {
  const fs::path p = fs::path(root) / "data" / "hub" / "keys" / "site-hub.pub";
  std::error_code ec;
  if (fs::is_symlink(p, ec) || !fs::is_regular_file(p, ec)) {
    return "DENIED: hub pub missing";
  }
  std::ifstream in(p, std::ios::binary);
  std::string raw((std::istreambuf_iterator<char>(in)), {});
  if (raw.size() != 32) return "DENIED: hub pub invalid";
  const auto* b = reinterpret_cast<const uint8_t*>(raw.data());
  const auto hex = plna::crypto::ToHex(std::span<const uint8_t>(b, raw.size()));
  if (hex.size() < 16) return hex;
  return hex.substr(0, 8) + "…" + hex.substr(hex.size() - 8);
}

std::string PowerStatusLine(const std::string& root) {
  const fs::path sock = fs::path(root) / "run" / "plna-ipc" / "powerd.sock";
  if (!fs::exists(sock)) return "powerd offline";
  const int fd = plna::ipc::ConnectUnix(sock.string());
  if (fd < 0) return "powerd offline";
  plna::ipc::BackendRequest req;
  req.id = "setup-power";
  req.package = "os.plna.shell";
  req.method = "status";
  req.body = json::object();
  const std::string secret = plna::ipc::DefaultIpcSecret();
  req.gateway = plna::ipc::MintBackendGateway(req.id, req.package, req.method,
                                              secret);
  if (!plna::ipc::WriteFrame(fd, plna::ipc::SerializeBackendRequest(req))) {
    plna::ipc::CloseFd(fd);
    return "powerd offline";
  }
  std::string raw;
  if (!plna::ipc::ReadFrame(fd, raw)) {
    plna::ipc::CloseFd(fd);
    return "powerd offline";
  }
  plna::ipc::CloseFd(fd);
  const auto resp = plna::ipc::ParseResponse(raw);
  if (!resp.ok) return "powerd error";
  const auto mode = resp.body.value("mode", "-");
  // powerd may stub pct=78 when !present — never display invented %.
  std::string line = std::string("powerd ") + mode;
  const bool present = resp.body.value("present", false);
  if (present && resp.body.contains("pct") && resp.body["pct"].is_number()) {
    line += " · " + std::to_string(resp.body["pct"].get<int>()) + "%";
    if (resp.body.value("charging", false)) line += " charging";
  } else {
    line += " · no battery";
  }
  if (resp.body.contains("methods") && resp.body["methods"].is_array()) {
    bool has_reboot = false;
    for (const auto& m : resp.body["methods"]) {
      if (m.is_string() &&
          (m.get<std::string>() == "reboot" ||
           m.get<std::string>() == "shutdown")) {
        has_reboot = true;
      }
    }
    if (!has_reboot) line += " · no reboot API";
  }
  return line;
}

std::string UpdatedStatusLine(const std::string& root) {
  const fs::path sock = fs::path(root) / "run" / "plna-ipc" / "updated.sock";
  if (!fs::exists(sock)) return "updated offline";
  const int fd = plna::ipc::ConnectUnix(sock.string());
  if (fd < 0) return "updated offline";
  plna::ipc::BackendRequest req;
  req.id = "setup-ota";
  req.package = "os.plna.shell";
  req.method = "status";
  req.body = json::object();
  const std::string secret = plna::ipc::DefaultIpcSecret();
  req.gateway = plna::ipc::MintBackendGateway(req.id, req.package, req.method,
                                              secret);
  if (!plna::ipc::WriteFrame(fd, plna::ipc::SerializeBackendRequest(req))) {
    plna::ipc::CloseFd(fd);
    return "updated offline";
  }
  std::string raw;
  if (!plna::ipc::ReadFrame(fd, raw)) {
    plna::ipc::CloseFd(fd);
    return "updated offline";
  }
  plna::ipc::CloseFd(fd);
  const auto resp = plna::ipc::ParseResponse(raw);
  if (!resp.ok) return "updated error";
  const auto slot = resp.body.value("active_slot", "-");
  const auto state = resp.body.value("state", "-");
  return "slot " + slot + " · " + state;
}

bool TryUnlock(SetupUi* ui, const std::string& root) {
  auto r = plna::harden::CheckOwnerPin(root, ui->pin);
  Scrub(&ui->pin);
  if (!r.ok) {
    ui->status = r.error.empty() ? "DENIED: wrong password" : r.error;
    return true;
  }
  ui->unlocked = true;
  ui->step = SetupStep::Menu;
  // Keep panel chosen by SetupUiOpen (e.g. Network deep-link from Dock).
  ui->status = ui->prefs.lang == "ru" ? "Параметры системы"
                                      : "System settings";
  SetupUiRefresh(ui, root);
  return true;
}

void DrawBtn(cairo_t* cr, double x, double y, double w, double h, const char* lab,
             bool on, double ar, double ag, double ab) {
  cairo_rectangle(cr, x, y, w, h);
  cairo_set_source_rgba(cr, ar, ag, ab, on ? 0.55 : 0.22);
  cairo_fill(cr);
  cairo_set_source_rgb(cr, 0.92, 0.96, 0.92);
  cairo_set_font_size(cr, 13);
  cairo_move_to(cr, x + 12, y + h * 0.65);
  cairo_show_text(cr, lab);
}

bool Ru(const SetupUi& ui) { return ui.prefs.lang == "ru"; }

const char* PanelLabel(SetupPanel p, bool ru) {
  switch (p) {
    case SetupPanel::System:
      return ru ? "Система" : "System";
    case SetupPanel::Network:
      return ru ? "Сеть и интернет" : "Network & internet";
    case SetupPanel::Appearance:
      return ru ? "Персонализация" : "Personalization";
    case SetupPanel::Security:
      return ru ? "Конфиденциальность" : "Privacy & security";
    case SetupPanel::Danger:
      return ru ? "Опасная зона" : "Danger Zone";
  }
  return "?";
}

void LowerInPlace(std::string* s) {
  for (char& c : *s)
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
}

const char* PanelSearchExtra(SetupPanel p) {
  switch (p) {
    case SetupPanel::System:
      return "about hub ota update обновл имя name system система";
    case SetupPanel::Network:
      return "wifi wi-fi network netd ethernet ssid сеть интернет";
    case SetupPanel::Appearance:
      return "theme language font brightness тема язык шрифт яркость";
    case SetupPanel::Security:
      return "password pin privacy security пароль ключ fingerprint";
    case SetupPanel::Danger:
      return "reset factory reboot shutdown сброс перезагрузка";
  }
  return "";
}

bool PanelMatchesSearch(SetupPanel p, const std::string& q, bool ru) {
  if (q.empty()) return true;
  std::string hay = std::string(PanelLabel(p, ru)) + " " + PanelSearchExtra(p);
  std::string needle = q;
  LowerInPlace(&hay);
  LowerInPlace(&needle);
  return hay.find(needle) != std::string::npos;
}

void DrawNavIcon(cairo_t* cr, SetupPanel p, double cx, double cy) {
  cairo_set_line_width(cr, 1.8);
  switch (p) {
    case SetupPanel::System:
      cairo_set_source_rgb(cr, 0.35, 0.65, 1.0);
      cairo_rectangle(cr, cx - 9, cy - 7, 18, 12);
      cairo_stroke(cr);
      cairo_move_to(cr, cx - 4, cy + 7);
      cairo_line_to(cr, cx + 4, cy + 7);
      cairo_stroke(cr);
      break;
    case SetupPanel::Network:
      cairo_set_source_rgb(cr, 0.3, 0.75, 1.0);
      cairo_arc(cr, cx, cy + 6, 2, 0, 6.28);
      cairo_fill(cr);
      cairo_arc(cr, cx, cy + 4, 6, 3.6, 5.8);
      cairo_stroke(cr);
      cairo_arc(cr, cx, cy + 4, 10, 3.7, 5.7);
      cairo_stroke(cr);
      break;
    case SetupPanel::Appearance:
      cairo_set_source_rgb(cr, 1.0, 0.55, 0.25);
      cairo_move_to(cr, cx - 2, cy + 8);
      cairo_line_to(cr, cx + 2, cy + 8);
      cairo_line_to(cr, cx + 2, cy - 2);
      cairo_line_to(cr, cx + 8, cy - 8);
      cairo_line_to(cr, cx + 2, cy - 4);
      cairo_close_path(cr);
      cairo_fill(cr);
      break;
    case SetupPanel::Security:
      cairo_set_source_rgb(cr, 0.65, 0.7, 0.75);
      cairo_move_to(cr, cx, cy - 9);
      cairo_line_to(cr, cx + 8, cy - 5);
      cairo_line_to(cr, cx + 8, cy + 2);
      cairo_curve_to(cr, cx + 8, cy + 8, cx, cy + 11, cx, cy + 11);
      cairo_curve_to(cr, cx, cy + 11, cx - 8, cy + 8, cx - 8, cy + 2);
      cairo_line_to(cr, cx - 8, cy - 5);
      cairo_close_path(cr);
      cairo_stroke(cr);
      break;
    case SetupPanel::Danger:
      cairo_set_source_rgb(cr, 1.0, 0.35, 0.28);
      cairo_move_to(cr, cx, cy - 9);
      cairo_line_to(cr, cx + 9, cy + 8);
      cairo_line_to(cr, cx - 9, cy + 8);
      cairo_close_path(cr);
      cairo_stroke(cr);
      break;
  }
}

void DrawSideItem(cairo_t* cr, int index, SetupPanel p, bool on, bool ru,
                  double ar, double ag, double ab) {
  const double x = 56;
  const double y = NavY(index);
  const double w = kSideW - 16;
  if (on) {
    cairo_rectangle(cr, x, y, w, kNavH);
    cairo_set_source_rgb(cr, 0.16, 0.17, 0.19);
    cairo_fill(cr);
    cairo_rectangle(cr, x, y + 6, 3, kNavH - 12);
    cairo_set_source_rgb(cr, ar, ag, ab);
    cairo_fill(cr);
  }
  DrawNavIcon(cr, p, x + 28, y + kNavH / 2.0);
  cairo_set_source_rgb(cr, on ? 0.95 : 0.78, on ? 0.97 : 0.80, on ? 0.95 : 0.78);
  cairo_set_font_size(cr, 13);
  cairo_move_to(cr, x + 48, y + 26);
  cairo_show_text(cr, PanelLabel(p, ru));
}

}

void SetupUiRefresh(SetupUi* ui, const std::string& root) {
  if (!ui) return;
  ui->wifi_line = WifiStatusViaNetd(root);
  ui->wifi_scan = ScanWifiViaNetd(root);
  ui->hub_pubkey_fp = HubPubkeyFingerprint(root);
  ui->hub_name = LoadHubName(root);
  ui->ota_line = UpdatedStatusLine(root);
  ui->power_line = PowerStatusLine(root);
  ui->about_line = Ru(*ui) ? "PLNA OS · Хаб · Security by devopstem"
                           : "PLNA OS · Hub · Security by devopstem";
  SyncThemeIndex(ui, root);
}

void SetupUiOpen(SetupUi* ui, const std::string& root, bool require_pin,
                 SetupPanel initial) {
  if (!ui) return;
  *ui = SetupUi{};
  ui->open = true;
  ui->panel = initial;
  ui->prefs = LoadUiPrefs(root);
  SyncThemeIndex(ui, root);
  SetupUiRefresh(ui, root);
  if (require_pin) {
    if (!plna::harden::OwnerPinConfigured(root)) {
      ui->need_pin = true;
      ui->unlocked = false;
      ui->step = SetupStep::Pin;
      ui->status = "DENIED: owner PIN not configured";
      return;
    }
    ui->need_pin = true;
    ui->unlocked = false;
    ui->step = SetupStep::Pin;
    ui->status = "Owner password — keyboard (Shift for A-Z / symbols)";
    return;
  }
  ui->need_pin = false;
  ui->unlocked = true;
  ui->step = SetupStep::Menu;
  ui->status = Ru(*ui) ? "Параметры системы" : "System settings";
}

void SetupUiClose(SetupUi* ui) {
  if (!ui) return;
  Scrub(&ui->pin);
  Scrub(&ui->pin_cur);
  Scrub(&ui->pin_new);
  Scrub(&ui->pin_confirm);
  Scrub(&ui->reset_pin);
  ui->open = false;
  ui->step = SetupStep::Done;
}

void SetupUiPaint(cairo_t* cr, const SetupUi& ui, int width, int height,
                  double ar, double ag, double ab) {
  const bool ru = Ru(ui);
  // Win11-like chrome: dark nav rail + content pane.
  cairo_rectangle(cr, 48, 120, kSideW + 24, height - 180);
  cairo_set_source_rgb(cr, 0.10, 0.11, 0.12);
  cairo_fill(cr);
  cairo_rectangle(cr, 48 + kSideW + 24, 120, width - 96 - (kSideW + 24),
                  height - 180);
  cairo_set_source_rgb(cr, 0.13, 0.14, 0.15);
  cairo_fill(cr);

  cairo_set_source_rgb(cr, 0.92, 0.94, 0.95);
  cairo_set_font_size(cr, 20);
  cairo_move_to(cr, 64, 152);
  cairo_show_text(cr, ru ? "Параметры" : "Settings");
  cairo_set_source_rgb(cr, 0.65, 0.70, 0.68);
  cairo_set_font_size(cr, 12);
  cairo_move_to(cr, 64, height - 28);
  cairo_show_text(cr, ui.status.c_str());
  if (ui.reboot_hint) {
    cairo_set_source_rgb(cr, 0.91, 0.72, 0.29);
    cairo_move_to(cr, kContentX0, height - 28);
    // powerd has no reboot API — preference hint only.
    cairo_show_text(cr, ru ? "Язык сохранён (reboot API нет)"
                           : "Language saved (no reboot API)");
  }

  if (ui.step == SetupStep::Pin || ui.step == SetupStep::ConfirmReset) {
    const bool reset = ui.step == SetupStep::ConfirmReset;
    const std::string& field = reset ? ui.reset_pin : ui.pin;
    cairo_set_source_rgb(cr, 0.92, 0.95, 0.93);
    cairo_set_font_size(cr, 18);
    cairo_move_to(cr, 72, 210);
    cairo_show_text(cr, reset ? (ru ? "Подтвердите пароль владельца"
                                    : "Confirm owner password")
                              : (ru ? "Пароль владельца"
                                    : "Owner password"));
    cairo_set_font_size(cr, 12);
    cairo_set_source_rgb(cr, 0.65, 0.72, 0.68);
    cairo_move_to(cr, 72, 232);
    cairo_show_text(
        cr, ru ? "Клавиатура EN/RU (Alt+Shift) · Backspace · Enter"
               : "Keyboard EN/RU (Alt+Shift) · Backspace · Enter");
    const std::string shown =
        field.empty() ? (ru ? "введите пароль…" : "type password…")
                      : std::string(field.size(), '*');
    cairo_rectangle(cr, 72, 250, 360, 44);
    cairo_set_source_rgba(cr, 0.05, 0.08, 0.1, 0.75);
    cairo_fill(cr);
    cairo_set_source_rgb(cr, 0.95, 0.98, 0.95);
    cairo_set_font_size(cr, 16);
    cairo_move_to(cr, 88, 278);
    cairo_show_text(cr, shown.c_str());
    DrawBtn(cr, 72, 320, 140, 44,
            reset ? (ru ? "Сбросить" : "Reset") : (ru ? "Войти" : "Unlock"),
            true, ar, ag, ab);
    DrawBtn(cr, 230, 320, 120, 44, ru ? "Отмена" : "Cancel", false, ar, ag, ab);
    return;
  }

  if (ui.step == SetupStep::ChangePin) {
    cairo_set_source_rgb(cr, 0.9, 0.95, 0.9);
    cairo_set_font_size(cr, 14);
    cairo_move_to(cr, 72, 230);
    cairo_show_text(cr, ru ? "Смена пароля владельца (Tab · Enter)"
                           : "Change owner password (Tab · Enter)");
    const char* labs[3] = {ru ? "Текущий" : "Current", ru ? "Новый" : "New",
                           ru ? "Ещё раз" : "Confirm"};
    const std::string* fields[3] = {&ui.pin_cur, &ui.pin_new, &ui.pin_confirm};
    for (int i = 0; i < 3; ++i) {
      const double y = 250 + i * 56;
      cairo_set_source_rgb(cr, 0.7, 0.8, 0.75);
      cairo_move_to(cr, 72, y);
      cairo_show_text(cr, labs[i]);
      cairo_rectangle(cr, 72, y + 8, 360, 36);
      cairo_set_source_rgba(cr, ar, ag, ab, ui.pin_field == i ? 0.35 : 0.18);
      cairo_fill(cr);
      cairo_set_source_rgb(cr, 0.95, 0.98, 0.95);
      const std::string shown =
          fields[i]->empty() ? "" : std::string(fields[i]->size(), '*');
      cairo_move_to(cr, 88, y + 32);
      cairo_show_text(cr, shown.c_str());
    }
    DrawBtn(cr, 72, 430, 140, 44, "Submit", true, ar, ag, ab);
    DrawBtn(cr, 230, 430, 120, 44, "Cancel", false, ar, ag, ab);
    return;
  }

  // Search (Win11-like "Find a setting")
  cairo_rectangle(cr, kSearchX, kSearchY, kSideW - 16, kSearchH);
  cairo_set_source_rgb(cr, ui.search_focus ? 0.18 : 0.12, 0.14, 0.16);
  cairo_fill(cr);
  cairo_set_source_rgb(cr, 0.55, 0.60, 0.58);
  cairo_set_font_size(cr, 12);
  cairo_move_to(cr, kSearchX + 12, kSearchY + 22);
  const std::string search_ph =
      ui.search.empty()
          ? (ru ? "Найти параметр" : "Find a setting")
          : ui.search;
  cairo_show_text(cr, search_ph.c_str());

  // Sidebar nav with icons + accent rail
  int shown = 0;
  for (int i = 0; i < 5; ++i) {
    const auto p = static_cast<SetupPanel>(i);
    if (!PanelMatchesSearch(p, ui.search, ru)) continue;
    DrawSideItem(cr, shown, p, ui.panel == p, ru, ar, ag, ab);
    ++shown;
  }
  DrawBtn(cr, 64, height - 120, (kSideW - 28) / 2, 36,
          ru ? "Сохранить" : "Save", false, ar, ag, ab);
  DrawBtn(cr, 64 + (kSideW - 28) / 2 + 8, height - 120, (kSideW - 28) / 2, 36,
          ru ? "Выход" : "Exit", false, ar, ag, ab);

  const double cx = kContentX0;
  cairo_set_source_rgb(cr, 0.95, 0.96, 0.97);
  cairo_set_font_size(cr, 22);
  cairo_move_to(cr, cx, 200);
  cairo_show_text(cr, PanelLabel(ui.panel, ru));

  if (ui.panel == SetupPanel::Network) {
    cairo_set_font_size(cr, 13);
    cairo_set_source_rgb(cr, 0.70, 0.76, 0.74);
    cairo_move_to(cr, cx, 230);
    cairo_show_text(cr, ru ? "Wi‑Fi и состояние сети (через netd)"
                           : "Wi‑Fi and link status (via netd)");
    cairo_move_to(cr, cx, 252);
    cairo_show_text(cr, ui.wifi_line.c_str());
    cairo_move_to(cr, cx, 274);
    cairo_show_text(cr, ru ? "Ethernet / прокси: нет API (не рисуем фейк)"
                           : "Ethernet / proxy: no API yet (no fake UI)");
    DrawBtn(cr, cx, 292, 120, 36, ru ? "Обновить" : "Scan", true, ar, ag, ab);
    DrawBtn(cr, cx + 140, 292, 140, 36, ru ? "Выбрать (stub)" : "Select (stub)",
            true, ar,
           ag, ab);
    DrawBtn(cr, cx + 300, 292, 140, 36,
            ru ? "Забыть (stub)" : "Forget (stub)", true, ar, ag, ab);
    const int max_rows = 6;
    for (int row = 0; row < max_rows; ++row) {
      const int idx = ui.wifi_scroll + row;
      if (idx < 0 || idx >= static_cast<int>(ui.wifi_scan.size())) break;
      const auto& e = ui.wifi_scan[static_cast<size_t>(idx)];
      const double y = 348 + row * 32;
      if (idx == ui.wifi_index) {
        cairo_rectangle(cr, cx, y - 18, 420, 28);
        cairo_set_source_rgba(cr, ar, ag, ab, 0.25);
        cairo_fill(cr);
      }
      cairo_set_source_rgb(cr, 0.9, 0.95, 0.9);
      cairo_move_to(cr, cx + 8, y);
      const std::string line =
          e.ssid + "  " + std::to_string(e.signal) + "dB  " + e.security;
      cairo_show_text(cr, line.substr(0, 56).c_str());
    }
  } else if (ui.panel == SetupPanel::Appearance) {
    cairo_set_source_rgb(cr, 0.70, 0.76, 0.74);
    cairo_set_font_size(cr, 13);
    cairo_move_to(cr, cx, 230);
    cairo_show_text(cr, ru ? "Язык, тема и размер текста"
                           : "Language, theme, and text size");
    DrawBtn(cr, cx, 250, 80, 40, "EN", ui.prefs.lang == "en", ar, ag, ab);
    DrawBtn(cr, cx + 100, 250, 80, 40, "RU", ui.prefs.lang == "ru", ar, ag, ab);
    DrawBtn(cr, cx, 310, 80, 40, "<", false, ar, ag, ab);
    DrawBtn(cr, cx + 100, 310, 220, 40, ui.prefs.theme.c_str(), true, ar, ag, ab);
    DrawBtn(cr, cx, 370, 100, 40, ru ? "Мелкий" : "Small",
           ui.prefs.font_scale == "small", ar, ag, ab);
    DrawBtn(cr, cx + 120, 370, 110, 40, ru ? "Средний" : "Medium",
           ui.prefs.font_scale == "medium", ar, ag, ab);
    DrawBtn(cr, cx + 250, 370, 100, 40, ru ? "Крупный" : "Large",
           ui.prefs.font_scale == "large", ar, ag, ab);
    DrawBtn(cr, cx, 430, 80, 40, "-", false, ar, ag, ab);
    DrawBtn(cr, cx + 100, 430, 80, 40, "+", false, ar, ag, ab);
    cairo_set_source_rgb(cr, 0.85, 0.9, 0.85);
    cairo_move_to(cr, cx + 200, 456);
    const std::string br =
        (ru ? "Яркость " : "Brightness ") + std::to_string(ui.prefs.brightness) +
        "%";
    cairo_show_text(cr, br.c_str());
  } else if (ui.panel == SetupPanel::Security) {
    DrawBtn(cr, cx, 250, 240, 40,
            ru ? "Сменить пароль владельца" : "Change owner password", true, ar,
            ag, ab);
    cairo_set_font_size(cr, 13);
    cairo_set_source_rgb(cr, 0.7, 0.8, 0.75);
    cairo_move_to(cr, cx, 320);
    cairo_show_text(cr, ru ? "Публичный ключ хаба (отпечаток):"
                           : "Hub public key (fingerprint):");
    cairo_set_source_rgb(cr, 0.9, 0.95, 0.9);
    cairo_move_to(cr, cx, 344);
    cairo_show_text(cr, ui.hub_pubkey_fp.c_str());
    cairo_set_source_rgb(cr, 0.55, 0.65, 0.58);
    cairo_move_to(cr, cx, 380);
    cairo_show_text(cr, ru ? "Журнал аудита: пока нет"
                           : "Audit log: not configured yet");
  } else if (ui.panel == SetupPanel::System) {
    cairo_set_font_size(cr, 14);
    cairo_set_source_rgb(cr, 0.70, 0.76, 0.74);
    cairo_move_to(cr, cx, 230);
    cairo_show_text(cr, ru ? "Об этом хабе и обновлениях ОС"
                           : "About this Hub and OS updates");
    cairo_set_source_rgb(cr, 0.9, 0.95, 0.9);
    cairo_move_to(cr, cx, 260);
    cairo_show_text(cr, ((ru ? "Имя: " : "Name: ") + ui.hub_name).c_str());
    cairo_move_to(cr, cx, 290);
    cairo_show_text(cr, ui.about_line.c_str());
    cairo_move_to(cr, cx, 320);
    cairo_show_text(cr, ((ru ? "Обновления: " : "Updates: ") + ui.ota_line).c_str());
    cairo_move_to(cr, cx, 350);
    cairo_show_text(cr, ((ru ? "Питание: " : "Power: ") + ui.power_line).c_str());
    DrawBtn(cr, cx, 380, 220, 40,
            ru ? "Проверить обновления" : "Check for updates", true, ar, ag, ab);
  } else if (ui.panel == SetupPanel::Danger) {
    cairo_set_source_rgb(cr, 1.0, 0.45, 0.35);
    cairo_set_font_size(cr, 13);
    cairo_move_to(cr, cx, 240);
    cairo_show_text(cr, ru ? "Опасные действия — нужен пароль владельца"
                           : "Destructive actions require Owner password");
    DrawBtn(cr, cx, 280, 220, 44,
            ru ? "Сброс до заводских" : "Factory Reset", true, 1.0, 0.3, 0.2);
    // No Reboot/Shutdown buttons — powerd has no such methods (fail closed).
    cairo_set_source_rgb(cr, 0.55, 0.6, 0.58);
    cairo_set_font_size(cr, 12);
    cairo_move_to(cr, cx, 350);
    cairo_show_text(cr, ui.power_line.c_str());
    cairo_move_to(cr, cx, 380);
    cairo_show_text(cr, ru ? "Reboot/Shutdown: нет в powerd (не рисуем кнопки)"
                           : "Reboot/Shutdown: not in powerd (no fake buttons)");
  }
  (void)width;
}

bool SetupUiClick(SetupUi* ui, const std::string& root, double x, double y,
                  int /*width*/, int height) {
  if (!ui || !ui->open) return false;

  if (ui->step == SetupStep::Pin) {
    if (Hit(x, y, 72, 320, 140, 44)) return TryUnlock(ui, root);
    if (Hit(x, y, 230, 320, 120, 44)) {
      SetupUiClose(ui);
      return true;
    }
    return false;
  }

  if (ui->step == SetupStep::ConfirmReset) {
    if (Hit(x, y, 72, 320, 140, 44)) {
      std::string err;
      if (!FactoryResetHub(root, ui->reset_pin, &err)) {
        ui->status = err.empty() ? "DENIED: factory reset" : err;
        Scrub(&ui->reset_pin);
        return true;
      }
      Scrub(&ui->reset_pin);
      ui->status = "Factory reset OK — reclaim Hub (OOBE)";
      ui->reclaim_hub = true;
      ui->open = false;
      ui->unlocked = false;
      return true;
    }
    if (Hit(x, y, 230, 320, 120, 44)) {
      Scrub(&ui->reset_pin);
      ui->step = SetupStep::Menu;
      ui->status = Ru(*ui) ? "Сброс отменён" : "Reset cancelled";
      return true;
    }
    return false;
  }

  if (ui->step == SetupStep::ChangePin) {
    for (int i = 0; i < 3; ++i) {
      if (Hit(x, y, 72, 258 + i * 56, 360, 36)) {
        ui->pin_field = i;
        return true;
      }
    }
    if (Hit(x, y, 72, 430, 140, 44)) {
      auto cur = plna::harden::CheckOwnerPin(root, ui->pin_cur);
      if (!cur.ok) {
        ui->status = "DENIED: current password";
        Scrub(&ui->pin_cur);
        return true;
      }
      std::string why;
      if (!ValidHubPassword(ui->pin_new, &why) ||
          ui->pin_new != ui->pin_confirm) {
        ui->status = why.empty() ? "DENIED: new password mismatch/policy" : why;
        Scrub(&ui->pin_new);
        Scrub(&ui->pin_confirm);
        return true;
      }
      auto set = plna::harden::SetOwnerPin(root, ui->pin_new);
      Scrub(&ui->pin_cur);
      Scrub(&ui->pin_new);
      Scrub(&ui->pin_confirm);
      if (!set.ok) {
        ui->status = set.error;
        return true;
      }
      ui->step = SetupStep::Menu;
      ui->status = "Owner password updated";
      return true;
    }
    if (Hit(x, y, 230, 430, 120, 44)) {
      Scrub(&ui->pin_cur);
      Scrub(&ui->pin_new);
      Scrub(&ui->pin_confirm);
      ui->step = SetupStep::Menu;
      ui->status = "Cancelled";
      return true;
    }
    return false;
  }

  if (ui->step != SetupStep::Menu || !ui->unlocked) return false;

  if (Hit(x, y, kSearchX, kSearchY, kSideW - 16, kSearchH)) {
    ui->search_focus = true;
    ui->status = Ru(*ui) ? "Поиск параметра" : "Find a setting";
    return true;
  }
  ui->search_focus = false;

  {
    int shown = 0;
    for (int i = 0; i < 5; ++i) {
      const auto p = static_cast<SetupPanel>(i);
      if (!PanelMatchesSearch(p, ui->search, Ru(*ui))) continue;
      if (Hit(x, y, 56, NavY(shown), kSideW - 16, kNavH)) {
        ui->panel = p;
        ui->status = PanelLabel(p, Ru(*ui));
        if (p == SetupPanel::Network || p == SetupPanel::System) {
          SetupUiRefresh(ui, root);
        }
        return true;
      }
      ++shown;
    }
  }
  const int save_w = (kSideW - 28) / 2;
  const int btn_y = (height > 200) ? (height - 120) : 520;
  if (Hit(x, y, 64, btn_y, save_w, 36)) {
    std::string err;
    if (!SaveUiPrefs(root, ui->prefs, &err)) {
      ui->status = err;
      return true;
    }
    ui->status = Ru(*ui) ? "Сохранено — F2 закрыть" : "Saved — F2 to close";
    return true;
  }
  if (Hit(x, y, 64 + save_w + 8, btn_y, save_w, 36)) {
    SetupUiClose(ui);
    return true;
  }

  const double cx = kContentX0;
  if (ui->panel == SetupPanel::Network) {
    if (Hit(x, y, cx, 292, 120, 36)) {
      SetupUiRefresh(ui, root);
      ui->status = "Wi-Fi scan " + std::to_string(ui->wifi_scan.size());
      return true;
    }
    if (Hit(x, y, cx + 140, 292, 140, 36)) {
      if (ui->wifi_index < 0 ||
          ui->wifi_index >= static_cast<int>(ui->wifi_scan.size())) {
        ui->status = "DENIED: select a network";
        return true;
      }
      const auto& ssid = ui->wifi_scan[static_cast<size_t>(ui->wifi_index)].ssid;
      std::string err;
      // Promote into trusted allowlist on disk, then mediated netd associate.
      if (!PersistPreferredWifi(root, ssid, &err)) {
        ui->status = err.empty() ? "DENIED: wifi profile" : err;
        return true;
      }
      if (!ConnectWifiViaNetd(root, ssid, &err)) {
        ui->status = err.empty() ? "DENIED: connect" : err;
        return true;
      }
      ui->status = "Connected (netd) " + ssid;
      SetupUiRefresh(ui, root);
      return true;
    }
    if (Hit(x, y, cx + 300, 292, 140, 36)) {
      std::string err;
      if (!ClearPreferredWifi(root, &err)) {
        ui->status = err;
        return true;
      }
      ui->status = "Preferred cleared via netd wifi_forget";
      SetupUiRefresh(ui, root);
      return true;
    }
    for (int row = 0; row < 6; ++row) {
      const int idx = ui->wifi_scroll + row;
      if (idx < 0 || idx >= static_cast<int>(ui->wifi_scan.size())) break;
      const double yy = 348 + row * 32;
      if (Hit(x, y, cx, yy - 18, 420, 28)) {
        ui->wifi_index = idx;
        ui->status = "selected " + ui->wifi_scan[static_cast<size_t>(idx)].ssid;
        return true;
      }
    }
  } else if (ui->panel == SetupPanel::Appearance) {
    if (Hit(x, y, cx, 250, 80, 40)) {
      ui->prefs.lang = "en";
      ui->reboot_hint = true;
      ui->status = "Language: EN";
      return true;
    }
    if (Hit(x, y, cx + 100, 250, 80, 40)) {
      ui->prefs.lang = "ru";
      ui->reboot_hint = true;
      ui->status = "Language: RU";
      return true;
    }
    auto ids = ListThemeIds(root);
    if (!ids.empty() && Hit(x, y, cx, 310, 80, 40)) {
      ui->theme_index =
          (ui->theme_index - 1 + static_cast<int>(ids.size())) %
          static_cast<int>(ids.size());
      ui->prefs.theme = ids[static_cast<size_t>(ui->theme_index)];
      ui->status = "Theme: " + ui->prefs.theme;
      return true;
    }
    if (!ids.empty() && Hit(x, y, cx + 100, 310, 220, 40)) {
      ui->theme_index =
          (ui->theme_index + 1) % static_cast<int>(ids.size());
      ui->prefs.theme = ids[static_cast<size_t>(ui->theme_index)];
      ui->status = "Theme: " + ui->prefs.theme;
      return true;
    }
    if (Hit(x, y, cx, 370, 100, 40)) {
      ui->prefs.font_scale = "small";
      ui->status = "Font: small";
      return true;
    }
    if (Hit(x, y, cx + 120, 370, 110, 40)) {
      ui->prefs.font_scale = "medium";
      ui->status = "Font: medium";
      return true;
    }
    if (Hit(x, y, cx + 250, 370, 100, 40)) {
      ui->prefs.font_scale = "large";
      ui->status = "Font: large";
      return true;
    }
    if (Hit(x, y, cx, 430, 80, 40)) {
      ui->prefs.brightness = std::max(20, ui->prefs.brightness - 10);
      ui->status = "Brightness: " + std::to_string(ui->prefs.brightness);
      return true;
    }
    if (Hit(x, y, cx + 100, 430, 80, 40)) {
      ui->prefs.brightness = std::min(100, ui->prefs.brightness + 10);
      ui->status = "Brightness: " + std::to_string(ui->prefs.brightness);
      return true;
    }
  } else if (ui->panel == SetupPanel::Security) {
    if (Hit(x, y, cx, 250, 240, 40)) {
      ui->step = SetupStep::ChangePin;
      ui->pin_field = 0;
      Scrub(&ui->pin_cur);
      Scrub(&ui->pin_new);
      Scrub(&ui->pin_confirm);
      ui->status = "Change owner password";
      return true;
    }
  } else if (ui->panel == SetupPanel::System) {
    if (Hit(x, y, cx, 380, 220, 40)) {
      SetupUiRefresh(ui, root);
      ui->status = "OTA " + ui->ota_line + " · " + ui->power_line;
      return true;
    }
  } else if (ui->panel == SetupPanel::Danger) {
    if (Hit(x, y, cx, 280, 220, 44)) {
      if (!plna::harden::OwnerPinConfigured(root)) {
        ui->status = "DENIED: owner PIN not configured";
        return true;
      }
      ui->step = SetupStep::ConfirmReset;
      Scrub(&ui->reset_pin);
      ui->status = "Factory Reset — enter Owner password";
      return true;
    }
  }
  return false;
}

bool SetupUiKey(SetupUi* ui, const std::string& root, uint32_t linux_code,
                bool shift, bool caps, std::string_view text) {
  if (!ui || !ui->open) return false;
  if (linux_code == 1) {  // Esc
    if (ui->search_focus && ui->step == SetupStep::Menu) {
      ui->search_focus = false;
      ui->search.clear();
      ui->status = Ru(*ui) ? "Параметры системы" : "System settings";
      return true;
    }
    if (ui->step == SetupStep::ChangePin || ui->step == SetupStep::ConfirmReset) {
      Scrub(&ui->pin_cur);
      Scrub(&ui->pin_new);
      Scrub(&ui->pin_confirm);
      Scrub(&ui->reset_pin);
      ui->step = SetupStep::Menu;
      ui->status = Ru(*ui) ? "Параметры системы" : "System settings";
      return true;
    }
    SetupUiClose(ui);
    return true;
  }
  if (ui->step == SetupStep::Menu && ui->unlocked && ui->search_focus) {
    if (linux_code == 14) {  // Backspace
      if (!ui->search.empty()) ui->search.pop_back();
      return true;
    }
    if (linux_code == 28) {  // Enter — leave search
      ui->search_focus = false;
      return true;
    }
    if (!text.empty()) {
      if (AppendUtf8Field(&ui->search, text, 48, false)) return true;
    } else if (AppendUsQwerty(&ui->search, linux_code, shift, 48, caps)) {
      return true;
    }
  }
  if (ui->step == SetupStep::Pin) {
    if (linux_code == 14) {
      if (!ui->pin.empty()) ui->pin.pop_back();
      return true;
    }
    if (linux_code == 28) return TryUnlock(ui, root);
    if (!text.empty()) {
      if (AppendUtf8Field(&ui->pin, text, 32, true)) return true;
    } else if (AppendSetupSecret(&ui->pin, linux_code, shift, caps)) {
      return true;
    }
  }
  if (ui->step == SetupStep::ConfirmReset) {
    if (linux_code == 14) {
      if (!ui->reset_pin.empty()) ui->reset_pin.pop_back();
      return true;
    }
    if (linux_code == 28) {
      std::string err;
      if (!FactoryResetHub(root, ui->reset_pin, &err)) {
        ui->status = err.empty() ? "DENIED: factory reset" : err;
        Scrub(&ui->reset_pin);
        return true;
      }
      Scrub(&ui->reset_pin);
      ui->status = "Factory reset OK — reclaim Hub (OOBE)";
      ui->reclaim_hub = true;
      ui->open = false;
      ui->unlocked = false;
      return true;
    }
    if (!text.empty()) {
      if (AppendUtf8Field(&ui->reset_pin, text, 32, true)) return true;
    } else if (AppendSetupSecret(&ui->reset_pin, linux_code, shift, caps)) {
      return true;
    }
  }
  if (ui->step == SetupStep::ChangePin) {
    if (linux_code == 15) {  // Tab
      ui->pin_field = (ui->pin_field + 1) % 3;
      return true;
    }
    std::string* f = &ui->pin_cur;
    if (ui->pin_field == 1) f = &ui->pin_new;
    if (ui->pin_field == 2) f = &ui->pin_confirm;
    if (linux_code == 14) {
      if (!f->empty()) f->pop_back();
      return true;
    }
    if (linux_code == 28) {
      // reuse click submit path via synthetic
      auto cur = plna::harden::CheckOwnerPin(root, ui->pin_cur);
      if (!cur.ok) {
        ui->status = "DENIED: current password";
        return true;
      }
      std::string why;
      if (!ValidHubPassword(ui->pin_new, &why) ||
          ui->pin_new != ui->pin_confirm) {
        ui->status = why.empty() ? "DENIED: new password mismatch/policy" : why;
        return true;
      }
      auto set = plna::harden::SetOwnerPin(root, ui->pin_new);
      Scrub(&ui->pin_cur);
      Scrub(&ui->pin_new);
      Scrub(&ui->pin_confirm);
      if (!set.ok) {
        ui->status = set.error;
        return true;
      }
      ui->step = SetupStep::Menu;
      ui->status = "Owner password updated";
      return true;
    }
    if (!text.empty()) {
      if (AppendUtf8Field(f, text, 32, true)) return true;
    } else if (AppendSetupSecret(f, linux_code, shift, caps)) {
      return true;
    }
  }
  if (ui->step == SetupStep::Menu && linux_code == 28) {
    std::string err;
    if (!SaveUiPrefs(root, ui->prefs, &err)) {
      ui->status = err;
      return true;
    }
    ui->status = Ru(*ui) ? "Сохранено" : "Saved";
    return true;
  }
  return false;
}

}
