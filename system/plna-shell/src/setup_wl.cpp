#include "setup_wl.hpp"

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

#include "hub_claim.hpp"
#include "scancode_text.hpp"
#include "wl_util.hpp"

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
constexpr double kCardW = 520;
constexpr double kRowH = 46;

// Content hit Y — keep paint + click in sync (OS settings cards).
constexpr double kSysCardY = 228;
constexpr double kSysBtnY = 428;
constexpr double kNetStatusY = 228;
constexpr double kNetBtnY = 318;
constexpr double kNetListY = 372;
constexpr double kAppLangY = 228;
constexpr double kAppThemeY = 300;
constexpr double kAppFontY = 372;
constexpr double kAppBrightY = 444;
constexpr double kSecBtnY = 228;
constexpr double kSecCardY = 288;
constexpr double kDangerWarnY = 228;
constexpr double kDangerBtnY = 318;

int NavY(int i) {
  return kNavY0 + i * (kNavH + kNavGap);
}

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

bool AppendSetupSecret(std::string* field, uint32_t linux_code, bool shift, bool caps = false) {
  return AppendUsQwerty(field, linux_code, shift, 32, caps);
}

std::string LoadHubName(const std::string& root) {
  for (const char* rel : {"data/system/hub_identity.json", "data/system/enroll.json"}) {
    const fs::path p = fs::path(root) / rel;
    if (!fs::is_regular_file(p))
      continue;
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
  if (raw.size() != 32)
    return "DENIED: hub pub invalid";
  const auto* b = reinterpret_cast<const uint8_t*>(raw.data());
  const auto hex = plna::crypto::ToHex(std::span<const uint8_t>(b, raw.size()));
  if (hex.size() < 16)
    return hex;
  return hex.substr(0, 8) + "…" + hex.substr(hex.size() - 8);
}

std::string PowerStatusLine(const std::string& root) {
  const fs::path sock = fs::path(root) / "run" / "plna-ipc" / "powerd.sock";
  if (!fs::exists(sock))
    return "powerd offline";
  const int fd = plna::ipc::ConnectUnix(sock.string());
  if (fd < 0)
    return "powerd offline";
  plna::ipc::BackendRequest req;
  req.id = "setup-power";
  req.package = "os.plna.shell";
  req.method = "status";
  req.body = json::object();
  const std::string secret = plna::ipc::DefaultIpcSecret();
  req.gateway = plna::ipc::MintBackendGateway(req.id, req.package, req.method, secret);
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
  if (!resp.ok)
    return "powerd error";
  const auto mode = resp.body.value("mode", "-");
  // powerd may stub pct=78 when !present — never display invented %.
  std::string line = std::string("powerd ") + mode;
  const bool present = resp.body.value("present", false);
  if (present && resp.body.contains("pct") && resp.body["pct"].is_number()) {
    line += " · " + std::to_string(resp.body["pct"].get<int>()) + "%";
    if (resp.body.value("charging", false))
      line += " charging";
  } else {
    line += " · no battery";
  }
  if (resp.body.contains("methods") && resp.body["methods"].is_array()) {
    bool has_reboot = false;
    for (const auto& m : resp.body["methods"]) {
      if (m.is_string() &&
          (m.get<std::string>() == "reboot" || m.get<std::string>() == "shutdown")) {
        has_reboot = true;
      }
    }
    if (!has_reboot)
      line += " · no reboot API";
  }
  return line;
}

std::string UpdatedStatusLine(const std::string& root) {
  const fs::path sock = fs::path(root) / "run" / "plna-ipc" / "updated.sock";
  if (!fs::exists(sock))
    return "updated offline";
  const int fd = plna::ipc::ConnectUnix(sock.string());
  if (fd < 0)
    return "updated offline";
  plna::ipc::BackendRequest req;
  req.id = "setup-ota";
  req.package = "os.plna.shell";
  req.method = "status";
  req.body = json::object();
  const std::string secret = plna::ipc::DefaultIpcSecret();
  req.gateway = plna::ipc::MintBackendGateway(req.id, req.package, req.method, secret);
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
  if (!resp.ok)
    return "updated error";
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
  ui->status = ui->prefs.lang == "ru" ? "Параметры системы" : "System settings";
  SetupUiRefresh(ui, root);
  return true;
}

void RoundRect(cairo_t* cr, double x, double y, double w, double h, double r) {
  if (r < 1.0) {
    cairo_rectangle(cr, x, y, w, h);
    return;
  }
  cairo_new_path(cr);
  cairo_move_to(cr, x + r, y);
  cairo_arc(cr, x + w - r, y + r, r, -1.5708, 0);
  cairo_arc(cr, x + w - r, y + h - r, r, 0, 1.5708);
  cairo_arc(cr, x + r, y + h - r, r, 1.5708, 3.1416);
  cairo_arc(cr, x + r, y + r, r, 3.1416, 4.7124);
  cairo_close_path(cr);
}

void DrawBtn(cairo_t* cr,
             double x,
             double y,
             double w,
             double h,
             const char* lab,
             bool on,
             double ar,
             double ag,
             double ab) {
  RoundRect(cr, x, y, w, h, 10);
  cairo_set_source_rgba(cr, ar, ag, ab, on ? 0.50 : 0.18);
  cairo_fill_preserve(cr);
  cairo_set_source_rgba(cr, ar, ag, ab, on ? 0.85 : 0.35);
  cairo_set_line_width(cr, 1.1);
  cairo_stroke(cr);
  cairo_set_source_rgb(cr, 0.94, 0.97, 0.95);
  cairo_set_font_size(cr, 13);
  cairo_text_extents_t te{};
  cairo_text_extents(cr, lab, &te);
  cairo_move_to(cr, x + (w - te.width) / 2.0 - te.x_bearing, y + (h + te.height) / 2.0);
  cairo_show_text(cr, lab);
}

void DrawCard(
    cairo_t* cr, double x, double y, double w, double h, double ar, double ag, double ab) {
  RoundRect(cr, x, y, w, h, 14);
  cairo_set_source_rgba(cr, 0.15, 0.17, 0.19, 0.96);
  cairo_fill_preserve(cr);
  cairo_set_source_rgba(cr, ar, ag, ab, 0.20);
  cairo_set_line_width(cr, 1.0);
  cairo_stroke(cr);
}

void DrawSectionCaption(
    cairo_t* cr, double x, double y, const char* text, double ar, double ag, double ab) {
  cairo_set_source_rgba(cr, ar, ag, ab, 0.75);
  cairo_set_font_size(cr, 11);
  cairo_move_to(cr, x, y);
  cairo_show_text(cr, text);
}

// OS settings row: caption left, value right (not a prose paragraph).
void DrawInfoRow(cairo_t* cr,
                 double x,
                 double y,
                 double w,
                 double h,
                 const char* label,
                 const std::string& value,
                 bool divider) {
  cairo_set_source_rgba(cr, 0.58, 0.64, 0.62, 1.0);
  cairo_set_font_size(cr, 12);
  cairo_move_to(cr, x + 18, y + 18);
  cairo_show_text(cr, label);
  std::string shown = value;
  if (shown.size() > 42)
    shown = shown.substr(0, 40) + "…";
  cairo_set_source_rgb(cr, 0.93, 0.96, 0.94);
  cairo_set_font_size(cr, 14);
  cairo_text_extents_t te{};
  cairo_text_extents(cr, shown.c_str(), &te);
  double vx = x + w - 18 - te.width;
  if (vx < x + 150)
    vx = x + 150;
  cairo_move_to(cr, vx, y + h * 0.62);
  cairo_show_text(cr, shown.c_str());
  if (divider) {
    cairo_set_source_rgba(cr, 1, 1, 1, 0.07);
    cairo_set_line_width(cr, 1.0);
    cairo_move_to(cr, x + 16, y + h);
    cairo_line_to(cr, x + w - 16, y + h);
    cairo_stroke(cr);
  }
}

bool Ru(const SetupUi& ui) {
  return ui.prefs.lang == "ru";
}

void QueueSetupToast(SetupUi* ui, const std::string& text, bool error) {
  if (!ui)
    return;
  ui->toast_pending = true;
  ui->toast_error = error;
  ui->toast_text = text;
}

// Persist ui_prefs + locale; status + toast show DENIED on fail (never silent).
bool PersistSetupPrefs(SetupUi* ui, const std::string& root, const char* ok_en, const char* ok_ru) {
  if (!ui)
    return false;
  std::string err;
  if (!SaveUiPrefs(root, ui->prefs, &err)) {
    ui->status = err.empty() ? "DENIED: save prefs" : err;
    QueueSetupToast(ui, ui->status, true);
    return false;
  }
  ui->status = Ru(*ui) ? ok_ru : ok_en;
  QueueSetupToast(ui, ui->status, false);
  return true;
}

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
  if (q.empty())
    return true;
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

void DrawSideItem(
    cairo_t* cr, int index, SetupPanel p, bool on, bool ru, double ar, double ag, double ab) {
  const double x = 56;
  const double y = NavY(index);
  const double w = kSideW - 16;
  if (on) {
    RoundRect(cr, x, y, w, kNavH, 10);
    cairo_set_source_rgb(cr, 0.16, 0.17, 0.19);
    cairo_fill(cr);
    RoundRect(cr, x, y + 6, 3, kNavH - 12, 1.5);
    cairo_set_source_rgba(cr, ar, ag, ab, 0.95);
    cairo_fill(cr);
  }
  DrawNavIcon(cr, p, x + 28, y + kNavH / 2.0);
  cairo_set_source_rgb(cr, on ? 0.95 : 0.78, on ? 0.97 : 0.80, on ? 0.95 : 0.78);
  cairo_set_font_size(cr, 13);
  cairo_move_to(cr, x + 48, y + 26);
  cairo_show_text(cr, PanelLabel(p, ru));
}

}  // namespace

void SetupUiRefresh(SetupUi* ui, const std::string& root) {
  if (!ui)
    return;
  ui->wifi_line = WifiStatusViaNetd(root);
  ui->wifi_scan = ScanWifiViaNetd(root);
  ui->hub_pubkey_fp = HubPubkeyFingerprint(root);
  ui->hub_name = LoadHubName(root);
  ui->ota_line = UpdatedStatusLine(root);
  ui->power_line = PowerStatusLine(root);
  ui->about_line =
      Ru(*ui) ? "PLNA OS · Хаб · Security by devopstem" : "PLNA OS · Hub · Security by devopstem";
  SyncThemeIndex(ui, root);
}

void SetupUiOpen(SetupUi* ui, const std::string& root, bool require_pin, SetupPanel initial) {
  if (!ui)
    return;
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
  if (!ui)
    return;
  Scrub(&ui->pin);
  Scrub(&ui->pin_cur);
  Scrub(&ui->pin_new);
  Scrub(&ui->pin_confirm);
  Scrub(&ui->reset_pin);
  ui->open = false;
  ui->step = SetupStep::Done;
}

void SetupUiPaint(
    cairo_t* cr, const SetupUi& ui, int width, int height, double ar, double ag, double ab) {
  const bool ru = Ru(ui);
  const double pane_h = height - 180.0;
  const double content_w = std::max(280.0, static_cast<double>(width) - 96.0 - (kSideW + 24));
  const double card_w = std::min(kCardW, content_w - 28.0);

  // Glass chrome: nav rail + content pane (rounded, not flat book pages).
  RoundRect(cr, 48, 120, kSideW + 24, pane_h, 16);
  cairo_set_source_rgb(cr, 0.09, 0.10, 0.11);
  cairo_fill(cr);
  RoundRect(cr, 48 + kSideW + 24, 120, content_w, pane_h, 16);
  cairo_set_source_rgb(cr, 0.12, 0.13, 0.14);
  cairo_fill(cr);

  cairo_set_source_rgb(cr, 0.94, 0.96, 0.95);
  cairo_set_font_size(cr, 20);
  cairo_move_to(cr, 64, 152);
  cairo_show_text(cr, ru ? "Параметры" : "Settings");
  cairo_set_source_rgb(cr, 0.58, 0.64, 0.62);
  cairo_set_font_size(cr, 12);
  cairo_move_to(cr, 64, height - 28);
  cairo_show_text(cr, ui.status.c_str());
  if (ui.reboot_hint) {
    cairo_set_source_rgb(cr, 0.91, 0.72, 0.29);
    cairo_move_to(cr, kContentX0, height - 28);
    cairo_show_text(cr, ru ? "Язык сохранён (reboot API нет)" : "Language saved (no reboot API)");
  }

  if (ui.step == SetupStep::Pin || ui.step == SetupStep::ConfirmReset) {
    const bool reset = ui.step == SetupStep::ConfirmReset;
    const std::string& field = reset ? ui.reset_pin : ui.pin;
    // Centered unlock card (not left-rail edge).
    constexpr double kPinW = 400;
    constexpr double kPinH = 200;
    const double px = (static_cast<double>(width) - kPinW) / 2.0;
    const double py = (static_cast<double>(height) - kPinH) / 2.0 - 24.0;
    DrawCard(cr, px, py, kPinW, kPinH, ar, ag, ab);
    cairo_set_source_rgb(cr, 0.94, 0.97, 0.95);
    cairo_set_font_size(cr, 18);
    cairo_move_to(cr, px + 20, py + 36);
    cairo_show_text(cr,
                    reset ? (ru ? "Подтвердите пароль владельца" : "Confirm owner password")
                          : (ru ? "Пароль владельца" : "Owner password"));
    const std::string shown = field.empty() ? (ru ? "введите пароль…" : "type password…")
                                            : std::string(field.size(), '*');
    RoundRect(cr, px + 20, py + 64, kPinW - 40, 44, 10);
    cairo_set_source_rgba(cr, 0.05, 0.08, 0.1, 0.75);
    cairo_fill_preserve(cr);
    cairo_set_source_rgba(cr, ar, ag, ab, 0.45);
    cairo_stroke(cr);
    cairo_set_source_rgb(cr, 0.95, 0.98, 0.95);
    cairo_set_font_size(cr, 16);
    cairo_move_to(cr, px + 36, py + 92);
    cairo_show_text(cr, shown.c_str());
    DrawBtn(cr,
            px + 20,
            py + 132,
            140,
            44,
            reset ? (ru ? "Сбросить" : "Reset") : (ru ? "Войти" : "Unlock"),
            true,
            ar,
            ag,
            ab);
    DrawBtn(cr, px + 180, py + 132, 120, 44, ru ? "Отмена" : "Cancel", false, ar, ag, ab);
    return;
  }

  if (ui.step == SetupStep::ChangePin) {
    DrawCard(cr, 72, 188, 420, 300, ar, ag, ab);
    cairo_set_source_rgb(cr, 0.94, 0.97, 0.95);
    cairo_set_font_size(cr, 15);
    cairo_move_to(cr, 92, 220);
    cairo_show_text(cr, ru ? "Смена пароля (Tab · Enter)" : "Change password (Tab · Enter)");
    const char* labs[3] = {
        ru ? "Текущий" : "Current", ru ? "Новый" : "New", ru ? "Ещё раз" : "Confirm"};
    const std::string* fields[3] = {&ui.pin_cur, &ui.pin_new, &ui.pin_confirm};
    for (int i = 0; i < 3; ++i) {
      const double y = 240 + i * 56;
      cairo_set_source_rgb(cr, 0.62, 0.68, 0.66);
      cairo_set_font_size(cr, 12);
      cairo_move_to(cr, 92, y);
      cairo_show_text(cr, labs[i]);
      RoundRect(cr, 92, y + 6, 360, 36, 8);
      cairo_set_source_rgba(cr, ar, ag, ab, ui.pin_field == i ? 0.35 : 0.14);
      cairo_fill_preserve(cr);
      cairo_set_source_rgba(cr, ar, ag, ab, ui.pin_field == i ? 0.7 : 0.25);
      cairo_stroke(cr);
      cairo_set_source_rgb(cr, 0.95, 0.98, 0.95);
      const std::string shown = fields[i]->empty() ? "" : std::string(fields[i]->size(), '*');
      cairo_move_to(cr, 108, y + 30);
      cairo_show_text(cr, shown.c_str());
    }
    DrawBtn(cr, 92, 420, 140, 44, ru ? "Сохранить" : "Submit", true, ar, ag, ab);
    DrawBtn(cr, 250, 420, 120, 44, ru ? "Отмена" : "Cancel", false, ar, ag, ab);
    return;
  }

  // Search
  RoundRect(cr, kSearchX, kSearchY, kSideW - 16, kSearchH, 8);
  cairo_set_source_rgb(cr, ui.search_focus ? 0.18 : 0.12, 0.14, 0.16);
  cairo_fill_preserve(cr);
  cairo_set_source_rgba(cr, ar, ag, ab, ui.search_focus ? 0.45 : 0.18);
  cairo_stroke(cr);
  cairo_set_source_rgb(cr, 0.55, 0.60, 0.58);
  cairo_set_font_size(cr, 12);
  cairo_move_to(cr, kSearchX + 12, kSearchY + 22);
  const std::string search_ph =
      ui.search.empty() ? (ru ? "Найти параметр" : "Find a setting") : ui.search;
  cairo_show_text(cr, search_ph.c_str());

  int shown = 0;
  for (int i = 0; i < 5; ++i) {
    const auto p = static_cast<SetupPanel>(i);
    if (!PanelMatchesSearch(p, ui.search, ru))
      continue;
    DrawSideItem(cr, shown, p, ui.panel == p, ru, ar, ag, ab);
    ++shown;
  }
  DrawBtn(
      cr, 64, height - 120, (kSideW - 28) / 2, 36, ru ? "Сохранить" : "Save", false, ar, ag, ab);
  DrawBtn(cr,
          64 + (kSideW - 28) / 2 + 8,
          height - 120,
          (kSideW - 28) / 2,
          36,
          ru ? "Выход" : "Exit",
          false,
          ar,
          ag,
          ab);

  const double cx = kContentX0;
  cairo_set_source_rgb(cr, 0.96, 0.97, 0.97);
  cairo_set_font_size(cr, 22);
  cairo_move_to(cr, cx, 168);
  cairo_show_text(cr, PanelLabel(ui.panel, ru));
  cairo_set_source_rgba(cr, 0.58, 0.64, 0.62, 1.0);
  cairo_set_font_size(cr, 12);
  cairo_move_to(cr, cx, 188);
  const char* sub = "";
  switch (ui.panel) {
    case SetupPanel::System:
      sub = ru ? "Об этом хабе" : "About this Hub";
      break;
    case SetupPanel::Network:
      sub = ru ? "Wi‑Fi через netd" : "Wi‑Fi via netd";
      break;
    case SetupPanel::Appearance:
      sub = ru ? "Язык, тема, текст" : "Language, theme, text";
      break;
    case SetupPanel::Security:
      sub = ru ? "Пароль и ключи сайта" : "Password and site keys";
      break;
    case SetupPanel::Danger:
      sub = ru ? "Необратимые действия" : "Irreversible actions";
      break;
  }
  cairo_show_text(cr, sub);

  if (ui.panel == SetupPanel::Network) {
    DrawCard(cr, cx, kNetStatusY, card_w, 72, ar, ag, ab);
    DrawInfoRow(cr, cx, kNetStatusY, card_w, 36, ru ? "Состояние" : "Status", ui.wifi_line, true);
    DrawInfoRow(cr,
                cx,
                kNetStatusY + 36,
                card_w,
                36,
                ru ? "Ethernet / прокси" : "Ethernet / proxy",
                ru ? "нет API" : "no API yet",
                false);
    DrawBtn(cr, cx, kNetBtnY, 110, 36, ru ? "Обновить" : "Scan", true, ar, ag, ab);
    DrawBtn(cr, cx + 122, kNetBtnY, 120, 36, ru ? "Подключить" : "Connect", true, ar, ag, ab);
    DrawBtn(cr, cx + 254, kNetBtnY, 110, 36, ru ? "Забыть" : "Forget", true, ar, ag, ab);

    const int max_rows = 5;
    const double list_h = 12.0 + max_rows * 36.0;
    DrawCard(cr, cx, kNetListY, card_w, list_h, ar, ag, ab);
    DrawSectionCaption(
        cr, cx + 18, kNetListY + 16, ru ? "ДОСТУПНЫЕ СЕТИ" : "AVAILABLE NETWORKS", ar, ag, ab);
    if (ui.wifi_scan.empty()) {
      cairo_set_source_rgba(cr, 0.62, 0.68, 0.66, 1.0);
      cairo_set_font_size(cr, 13);
      cairo_move_to(cr, cx + 18, kNetListY + 48);
      cairo_show_text(cr, ru ? "Пусто — нажмите Обновить" : "Empty — tap Scan");
    }
    for (int row = 0; row < max_rows; ++row) {
      const int idx = ui.wifi_scroll + row;
      if (idx < 0 || idx >= static_cast<int>(ui.wifi_scan.size()))
        break;
      const auto& e = ui.wifi_scan[static_cast<size_t>(idx)];
      const double y = kNetListY + 24 + row * 36;
      if (idx == ui.wifi_index) {
        RoundRect(cr, cx + 8, y, card_w - 16, 32, 8);
        cairo_set_source_rgba(cr, ar, ag, ab, 0.22);
        cairo_fill(cr);
      }
      cairo_set_source_rgb(cr, 0.92, 0.96, 0.93);
      cairo_set_font_size(cr, 13);
      cairo_move_to(cr, cx + 18, y + 21);
      const std::string line =
          e.ssid + "  ·  " + std::to_string(e.signal) + " dB  ·  " + e.security;
      cairo_show_text(cr, line.substr(0, 54).c_str());
    }
  } else if (ui.panel == SetupPanel::Appearance) {
    DrawCard(cr, cx, kAppLangY, card_w, 56, ar, ag, ab);
    DrawSectionCaption(cr, cx + 18, kAppLangY + 16, ru ? "ЯЗЫК" : "LANGUAGE", ar, ag, ab);
    DrawBtn(cr, cx + card_w - 196, kAppLangY + 10, 80, 36, "EN", ui.prefs.lang == "en", ar, ag, ab);
    DrawBtn(cr, cx + card_w - 106, kAppLangY + 10, 80, 36, "RU", ui.prefs.lang == "ru", ar, ag, ab);

    DrawCard(cr, cx, kAppThemeY, card_w, 56, ar, ag, ab);
    DrawSectionCaption(cr, cx + 18, kAppThemeY + 16, ru ? "ТЕМА" : "THEME", ar, ag, ab);
    DrawBtn(cr, cx + card_w - 286, kAppThemeY + 10, 44, 36, "<", false, ar, ag, ab);
    DrawBtn(
        cr, cx + card_w - 232, kAppThemeY + 10, 160, 36, ui.prefs.theme.c_str(), true, ar, ag, ab);
    DrawBtn(cr, cx + card_w - 62, kAppThemeY + 10, 44, 36, ">", false, ar, ag, ab);

    DrawCard(cr, cx, kAppFontY, card_w, 56, ar, ag, ab);
    DrawSectionCaption(cr, cx + 18, kAppFontY + 16, ru ? "ТЕКСТ" : "TEXT SIZE", ar, ag, ab);
    DrawBtn(cr,
            cx + card_w - 316,
            kAppFontY + 10,
            90,
            36,
            ru ? "Мелкий" : "Small",
            ui.prefs.font_scale == "small",
            ar,
            ag,
            ab);
    DrawBtn(cr,
            cx + card_w - 216,
            kAppFontY + 10,
            100,
            36,
            ru ? "Средний" : "Medium",
            ui.prefs.font_scale == "medium",
            ar,
            ag,
            ab);
    DrawBtn(cr,
            cx + card_w - 106,
            kAppFontY + 10,
            90,
            36,
            ru ? "Крупный" : "Large",
            ui.prefs.font_scale == "large",
            ar,
            ag,
            ab);

    DrawCard(cr, cx, kAppBrightY, card_w, 56, ar, ag, ab);
    const std::string br = std::to_string(ui.prefs.brightness) + "%";
    DrawSectionCaption(cr, cx + 18, kAppBrightY + 16, ru ? "ЯРКОСТЬ" : "BRIGHTNESS", ar, ag, ab);
    DrawBtn(cr, cx + card_w - 196, kAppBrightY + 10, 44, 36, "−", false, ar, ag, ab);
    cairo_set_source_rgb(cr, 0.92, 0.96, 0.93);
    cairo_set_font_size(cr, 14);
    cairo_text_extents_t be{};
    cairo_text_extents(cr, br.c_str(), &be);
    cairo_move_to(cr, cx + card_w - 140 - be.width / 2.0, kAppBrightY + 34);
    cairo_show_text(cr, br.c_str());
    DrawBtn(cr, cx + card_w - 106, kAppBrightY + 10, 44, 36, "+", false, ar, ag, ab);
  } else if (ui.panel == SetupPanel::Security) {
    DrawBtn(cr,
            cx,
            kSecBtnY,
            260,
            40,
            ru ? "Сменить пароль владельца" : "Change owner password",
            true,
            ar,
            ag,
            ab);
    DrawCard(cr, cx, kSecCardY, card_w, kRowH * 2 + 8, ar, ag, ab);
    DrawInfoRow(cr,
                cx,
                kSecCardY + 4,
                card_w,
                kRowH,
                ru ? "Ключ хаба" : "Hub public key",
                ui.hub_pubkey_fp,
                true);
    DrawInfoRow(cr,
                cx,
                kSecCardY + 4 + kRowH,
                card_w,
                kRowH,
                ru ? "Аудит" : "Audit log",
                ru ? "ещё не настроен" : "not configured yet",
                false);
  } else if (ui.panel == SetupPanel::System) {
    DrawCard(cr, cx, kSysCardY, card_w, kRowH * 4 + 8, ar, ag, ab);
    DrawInfoRow(
        cr, cx, kSysCardY + 4, card_w, kRowH, ru ? "Имя хаба" : "Hub name", ui.hub_name, true);
    DrawInfoRow(cr,
                cx,
                kSysCardY + 4 + kRowH,
                card_w,
                kRowH,
                ru ? "О системе" : "About",
                ui.about_line,
                true);
    DrawInfoRow(cr,
                cx,
                kSysCardY + 4 + kRowH * 2,
                card_w,
                kRowH,
                ru ? "Обновления" : "Updates",
                ui.ota_line,
                true);
    DrawInfoRow(cr,
                cx,
                kSysCardY + 4 + kRowH * 3,
                card_w,
                kRowH,
                ru ? "Питание" : "Power",
                ui.power_line,
                false);
    DrawBtn(cr,
            cx,
            kSysBtnY,
            240,
            40,
            ru ? "Проверить обновления" : "Check for updates",
            true,
            ar,
            ag,
            ab);
  } else if (ui.panel == SetupPanel::Danger) {
    DrawCard(cr, cx, kDangerWarnY, card_w, 72, 1.0, 0.35, 0.28);
    cairo_set_source_rgb(cr, 1.0, 0.55, 0.42);
    cairo_set_font_size(cr, 13);
    cairo_move_to(cr, cx + 18, kDangerWarnY + 28);
    cairo_show_text(cr, ru ? "Нужен пароль владельца" : "Owner password required");
    cairo_set_source_rgba(cr, 0.75, 0.70, 0.68, 1.0);
    cairo_set_font_size(cr, 12);
    cairo_move_to(cr, cx + 18, kDangerWarnY + 52);
    cairo_show_text(cr,
                    ru ? "Стирает enroll / PIN / ключи / Store / Wi‑Fi"
                       : "Wipes enroll / PIN / keys / Store / Wi‑Fi");
    DrawBtn(cr,
            cx,
            kDangerBtnY,
            240,
            44,
            ru ? "Сброс до заводских" : "Factory Reset",
            true,
            1.0,
            0.3,
            0.2);
    DrawCard(cr, cx, kDangerBtnY + 60, card_w, kRowH * 2 + 8, ar, ag, ab);
    DrawInfoRow(
        cr, cx, kDangerBtnY + 64, card_w, kRowH, ru ? "Питание" : "Power", ui.power_line, true);
    DrawInfoRow(cr,
                cx,
                kDangerBtnY + 64 + kRowH,
                card_w,
                kRowH,
                "Reboot / Shutdown",
                ru ? "нет в powerd" : "not in powerd",
                false);
  }
}

// Hit-test for the Setup pane: PIN unlock overlay, factory-reset confirm, WiFi
// row select/connect, and power actions. Coordinates are surface-local; root is
// the jailed sysroot for netd/wifi/power IPC. Returns true when the click was
// consumed (including modal dismiss). Fail closed on missing UI / unlock deny.
bool SetupUiClick(SetupUi* ui, const std::string& root, double x, double y, int width, int height) {
  if (!ui || !ui->open)
    return false;

  // Centered modal metrics shared by PIN unlock and factory-reset confirm.
  auto pin_card = [&](double* ox, double* oy) {
    constexpr double kPinW = 400;
    constexpr double kPinH = 200;
    *ox = (static_cast<double>(width) - kPinW) / 2.0;
    *oy = (static_cast<double>(height) - kPinH) / 2.0 - 24.0;
  };

  // Owner PIN gate — Unlock / Cancel only; no WiFi until unlocked.
  if (ui->step == SetupStep::Pin) {
    double px = 0, py = 0;
    pin_card(&px, &py);
    if (Hit(x, y, px + 20, py + 132, 140, 44))
      return TryUnlock(ui, root);
    if (Hit(x, y, px + 180, py + 132, 120, 44)) {
      SetupUiClose(ui);
      return true;
    }
    return false;
  }

  // Destructive confirm — requires a prior successful PIN unlock in this session.
  if (ui->step == SetupStep::ConfirmReset) {
    double px = 0, py = 0;
    pin_card(&px, &py);
    if (Hit(x, y, px + 20, py + 132, 140, 44)) {
      std::string err;
      if (!FactoryResetHub(root, ui->reset_pin, &err)) {
        ui->status = err.empty() ? "DENIED: factory reset" : err;
        QueueSetupToast(ui, ui->status, true);
        Scrub(&ui->reset_pin);
        return true;
      }
      Scrub(&ui->reset_pin);
      ui->status = "Factory reset OK — blank OOBE";
      QueueSetupToast(ui, ui->status, false);
      ui->reclaim_hub = true;
      ui->open = false;
      ui->unlocked = false;
      return true;
    }
    if (Hit(x, y, px + 180, py + 132, 120, 44)) {
      Scrub(&ui->reset_pin);
      ui->step = SetupStep::Menu;
      ui->status = Ru(*ui) ? "Сброс отменён" : "Reset cancelled";
      return true;
    }
    return false;
  }

  if (ui->step == SetupStep::ChangePin) {
    for (int i = 0; i < 3; ++i) {
      if (Hit(x, y, 92, 246 + i * 56, 360, 36)) {
        ui->pin_field = i;
        return true;
      }
    }
    if (Hit(x, y, 92, 420, 140, 44)) {
      auto cur = plna::harden::CheckOwnerPin(root, ui->pin_cur);
      if (!cur.ok) {
        ui->status = "DENIED: current password";
        Scrub(&ui->pin_cur);
        return true;
      }
      std::string why;
      if (!ValidHubPassword(ui->pin_new, &why) || ui->pin_new != ui->pin_confirm) {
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
    if (Hit(x, y, 250, 420, 120, 44)) {
      Scrub(&ui->pin_cur);
      Scrub(&ui->pin_new);
      Scrub(&ui->pin_confirm);
      ui->step = SetupStep::Menu;
      ui->status = "Cancelled";
      return true;
    }
    return false;
  }

  if (ui->step != SetupStep::Menu || !ui->unlocked)
    return false;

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
      if (!PanelMatchesSearch(p, ui->search, Ru(*ui)))
        continue;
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
    PersistSetupPrefs(ui, root, "Saved — F2 to close", "Сохранено — F2 закрыть");
    return true;
  }
  if (Hit(x, y, 64 + save_w + 8, btn_y, save_w, 36)) {
    SetupUiClose(ui);
    return true;
  }

  const double cx = kContentX0;
  const double card_w = kCardW;
  if (ui->panel == SetupPanel::Network) {
    if (Hit(x, y, cx, kNetBtnY, 110, 36)) {
      SetupUiRefresh(ui, root);
      ui->status = "Wi-Fi scan " + std::to_string(ui->wifi_scan.size());
      return true;
    }
    if (Hit(x, y, cx + 122, kNetBtnY, 120, 36)) {
      if (ui->wifi_index < 0 || ui->wifi_index >= static_cast<int>(ui->wifi_scan.size())) {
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
    if (Hit(x, y, cx + 254, kNetBtnY, 110, 36)) {
      std::string err;
      if (!ClearPreferredWifi(root, &err)) {
        ui->status = err;
        return true;
      }
      ui->status = "Preferred cleared via netd wifi_forget";
      SetupUiRefresh(ui, root);
      return true;
    }
    for (int row = 0; row < 5; ++row) {
      const int idx = ui->wifi_scroll + row;
      if (idx < 0 || idx >= static_cast<int>(ui->wifi_scan.size()))
        break;
      const double yy = kNetListY + 24 + row * 36;
      if (Hit(x, y, cx + 8, yy, card_w - 16, 32)) {
        ui->wifi_index = idx;
        ui->status = "selected " + ui->wifi_scan[static_cast<size_t>(idx)].ssid;
        return true;
      }
    }
  } else if (ui->panel == SetupPanel::Appearance) {
    // Appearance applies + persists immediately (OS-like; Save still works).
    if (Hit(x, y, cx + card_w - 196, kAppLangY + 10, 80, 36)) {
      ui->prefs.lang = "en";
      ui->reboot_hint = false;
      PersistSetupPrefs(ui, root, "Language: EN (saved)", "Язык: EN (сохранено)");
      return true;
    }
    if (Hit(x, y, cx + card_w - 106, kAppLangY + 10, 80, 36)) {
      ui->prefs.lang = "ru";
      ui->reboot_hint = false;
      PersistSetupPrefs(ui, root, "Language: RU (saved)", "Язык: RU (сохранено)");
      return true;
    }
    auto ids = ListThemeIds(root);
    if (!ids.empty() && Hit(x, y, cx + card_w - 286, kAppThemeY + 10, 44, 36)) {
      ui->theme_index =
          (ui->theme_index - 1 + static_cast<int>(ids.size())) % static_cast<int>(ids.size());
      ui->prefs.theme = ids[static_cast<size_t>(ui->theme_index)];
      PersistSetupPrefs(ui,
                        root,
                        ("Theme: " + ui->prefs.theme + " (saved)").c_str(),
                        ("Тема: " + ui->prefs.theme + " (сохранено)").c_str());
      return true;
    }
    if (!ids.empty() && (Hit(x, y, cx + card_w - 232, kAppThemeY + 10, 160, 36) ||
                         Hit(x, y, cx + card_w - 62, kAppThemeY + 10, 44, 36))) {
      ui->theme_index = (ui->theme_index + 1) % static_cast<int>(ids.size());
      ui->prefs.theme = ids[static_cast<size_t>(ui->theme_index)];
      PersistSetupPrefs(ui,
                        root,
                        ("Theme: " + ui->prefs.theme + " (saved)").c_str(),
                        ("Тема: " + ui->prefs.theme + " (сохранено)").c_str());
      return true;
    }
    if (Hit(x, y, cx + card_w - 316, kAppFontY + 10, 90, 36)) {
      ui->prefs.font_scale = "small";
      PersistSetupPrefs(ui, root, "Font: small (saved)", "Шрифт: мелкий (сохранено)");
      return true;
    }
    if (Hit(x, y, cx + card_w - 216, kAppFontY + 10, 100, 36)) {
      ui->prefs.font_scale = "medium";
      PersistSetupPrefs(ui, root, "Font: medium (saved)", "Шрифт: средний (сохранено)");
      return true;
    }
    if (Hit(x, y, cx + card_w - 106, kAppFontY + 10, 90, 36)) {
      ui->prefs.font_scale = "large";
      PersistSetupPrefs(ui, root, "Font: large (saved)", "Шрифт: крупный (сохранено)");
      return true;
    }
    if (Hit(x, y, cx + card_w - 196, kAppBrightY + 10, 44, 36)) {
      ui->prefs.brightness = std::max(20, ui->prefs.brightness - 10);
      PersistSetupPrefs(
          ui,
          root,
          ("Brightness: " + std::to_string(ui->prefs.brightness) + " (saved)").c_str(),
          ("Яркость: " + std::to_string(ui->prefs.brightness) + " (сохранено)").c_str());
      return true;
    }
    if (Hit(x, y, cx + card_w - 106, kAppBrightY + 10, 44, 36)) {
      ui->prefs.brightness = std::min(100, ui->prefs.brightness + 10);
      PersistSetupPrefs(
          ui,
          root,
          ("Brightness: " + std::to_string(ui->prefs.brightness) + " (saved)").c_str(),
          ("Яркость: " + std::to_string(ui->prefs.brightness) + " (сохранено)").c_str());
      return true;
    }
  } else if (ui->panel == SetupPanel::Security) {
    if (Hit(x, y, cx, kSecBtnY, 260, 40)) {
      ui->step = SetupStep::ChangePin;
      ui->pin_field = 0;
      Scrub(&ui->pin_cur);
      Scrub(&ui->pin_new);
      Scrub(&ui->pin_confirm);
      ui->status = "Change owner password";
      return true;
    }
  } else if (ui->panel == SetupPanel::System) {
    if (Hit(x, y, cx, kSysBtnY, 240, 40)) {
      SetupUiRefresh(ui, root);
      ui->status = "OTA " + ui->ota_line + " · " + ui->power_line;
      return true;
    }
  } else if (ui->panel == SetupPanel::Danger) {
    if (Hit(x, y, cx, kDangerBtnY, 240, 44)) {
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

bool SetupUiKey(SetupUi* ui,
                const std::string& root,
                uint32_t linux_code,
                bool shift,
                bool caps,
                std::string_view text) {
  if (!ui || !ui->open)
    return false;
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
      if (!ui->search.empty())
        ui->search.pop_back();
      return true;
    }
    if (linux_code == 28) {  // Enter — leave search
      ui->search_focus = false;
      return true;
    }
    if (!text.empty()) {
      if (AppendUtf8Field(&ui->search, text, 48, false))
        return true;
    } else if (AppendUsQwerty(&ui->search, linux_code, shift, 48, caps)) {
      return true;
    }
  }
  if (ui->step == SetupStep::Pin) {
    if (linux_code == 14) {
      if (!ui->pin.empty())
        ui->pin.pop_back();
      return true;
    }
    if (linux_code == 28)
      return TryUnlock(ui, root);
    if (!text.empty()) {
      if (AppendUtf8Field(&ui->pin, text, 32, true))
        return true;
    } else if (AppendSetupSecret(&ui->pin, linux_code, shift, caps)) {
      return true;
    }
  }
  if (ui->step == SetupStep::ConfirmReset) {
    if (linux_code == 14) {
      if (!ui->reset_pin.empty())
        ui->reset_pin.pop_back();
      return true;
    }
    if (linux_code == 28) {
      std::string err;
      if (!FactoryResetHub(root, ui->reset_pin, &err)) {
        ui->status = err.empty() ? "DENIED: factory reset" : err;
        QueueSetupToast(ui, ui->status, true);
        Scrub(&ui->reset_pin);
        return true;
      }
      Scrub(&ui->reset_pin);
      ui->status = "Factory reset OK — blank OOBE";
      QueueSetupToast(ui, ui->status, false);
      ui->reclaim_hub = true;
      ui->open = false;
      ui->unlocked = false;
      return true;
    }
    if (!text.empty()) {
      if (AppendUtf8Field(&ui->reset_pin, text, 32, true))
        return true;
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
    if (ui->pin_field == 1)
      f = &ui->pin_new;
    if (ui->pin_field == 2)
      f = &ui->pin_confirm;
    if (linux_code == 14) {
      if (!f->empty())
        f->pop_back();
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
      if (!ValidHubPassword(ui->pin_new, &why) || ui->pin_new != ui->pin_confirm) {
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
      if (AppendUtf8Field(f, text, 32, true))
        return true;
    } else if (AppendSetupSecret(f, linux_code, shift, caps)) {
      return true;
    }
  }
  if (ui->step == SetupStep::Menu && linux_code == 28) {
    PersistSetupPrefs(ui, root, "Saved", "Сохранено");
    return true;
  }
  return false;
}

}  // namespace plna::shell
