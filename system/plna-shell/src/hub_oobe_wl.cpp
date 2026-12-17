#include "hub_oobe_wl.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string_view>
#include <vector>

#include "plna/harden/owner_pin.hpp"

#include "scancode_text.hpp"
#include "wl_util.hpp"

namespace plna::shell {
namespace {

struct SphereOpt {
  const char* id;
  const char* label_en;
  const char* label_ru;
};

constexpr SphereOpt kSpheres[] = {
    {"game_club", "Game Club", "Game Club"},
    {"retail", "Retail Store", "Магазин"},
    {"smart_home", "Smart Home", "Умный дом"},
};
constexpr int kSphereCount = 3;

struct RoleOpt {
  const char* id;  // device_role; empty = info-only (no claim)
  const char* label_en;
  const char* label_ru;
  bool claimable;  // Hub OOBE only claims site.hub
};

// Hub PC OOBE: only site.hub is claimable here. Terminals (room/POS/merch/zone)
// enroll later via Hub QR — do not list them as fake choices (confuses operators).
void RolesForDomain(const std::string& domain, std::vector<RoleOpt>* out) {
  out->clear();
  if (domain == "game_club") {
    out->push_back({"site.hub", "Game Club Server (Hub)", "Сервер клуба (Hub)", true});
  } else if (domain == "retail") {
    out->push_back({"site.hub", "Retail Site Hub (Server)", "Сервер магазина (Hub)", true});
  } else {
    out->push_back({"site.hub", "Smart Home Hub (Server)", "Хаб умного дома", true});
  }
}

void NamePresetsForDomain(const std::string& domain, std::vector<const char*>* out) {
  out->clear();
  if (domain == "game_club") {
    out->push_back("Game Club");
    out->push_back("Club Hub");
    out->push_back("VIP Club");
  } else if (domain == "retail") {
    out->push_back("Retail Store");
    out->push_back("Shop Hub");
    out->push_back("Market");
  } else {
    out->push_back("Smart Home");
    out->push_back("Home Hub");
    out->push_back("House");
  }
}

void ClampWifiScroll(HubOobeUi* ui) {
  if (!ui)
    return;
  const int n = static_cast<int>(ui->wifi_scan.size());
  const int max_scroll = std::max(0, n - kHubWifiVisible);
  if (ui->wifi_scroll < 0)
    ui->wifi_scroll = 0;
  if (ui->wifi_scroll > max_scroll)
    ui->wifi_scroll = max_scroll;
}

void SyncStatus(HubOobeUi* ui) {
  if (!ui)
    return;
  const bool ru = ui->lang == "ru";
  switch (ui->step) {
    case HubOobeStep::Language:
      ui->status = ru ? "Выберите язык" : "Select language";
      break;
    case HubOobeStep::Network:
      ui->status = ru ? "Сеть" : "Network";
      break;
    case HubOobeStep::Sphere:
      ui->status = ru ? "Сфера" : "Sphere";
      break;
    case HubOobeStep::Role:
      ui->status = ru ? "Роль устройства" : "Device role";
      break;
    case HubOobeStep::SiteName:
      ui->status = ru ? "Имя сайта" : "Site name";
      break;
    case HubOobeStep::Password:
      ui->status = ru ? "Пароль владельца + подтверждение" : "Owner password + confirmation";
      break;
    case HubOobeStep::Keys:
      ui->status = ru ? "Создание ключей…" : "Creating keys…";
      break;
    case HubOobeStep::Recovery:
      ui->status = ru ? "Сохраните 5 кусков (3 из 5)" : "Save 5 shares (3-of-5)";
      break;
    case HubOobeStep::Login:
      ui->status = ui->recovery_entry ? (ru ? "Восстановление (3 куска)" : "Recovery (3 shares)")
                                      : (ru ? "Вход" : "Sign in");
      break;
    case HubOobeStep::Splash:
      ui->status = ru ? "Добро пожаловать" : "Welcome";
      break;
    case HubOobeStep::Done:
      break;
  }
}

std::string* ActiveField(HubOobeUi* ui) {
  if (!ui)
    return nullptr;
  if (ui->step == HubOobeStep::Password) {
    return ui->password_focus == 0 ? &ui->password : &ui->password_confirm;
  }
  if (ui->step == HubOobeStep::Login) {
    if (ui->recovery_entry) {
      if (ui->recovery_phase == 0) {
        if (ui->recovery_share_inputs.size() < 3) {
          ui->recovery_share_inputs.resize(3);
        }
        if (ui->recovery_share_slot < 0 || ui->recovery_share_slot > 2) {
          ui->recovery_share_slot = 0;
        }
        return &ui->recovery_share_inputs[static_cast<size_t>(ui->recovery_share_slot)];
      }
      if (ui->recovery_phase == 1)
        return &ui->recovery_new_pin;
      return &ui->recovery_new_confirm;
    }
    return &ui->login_password;
  }
  return nullptr;
}

std::string PasswordRejectReason(std::string_view pw, bool ru) {
  if (pw.size() < 8) {
    return ru ? "Минимум 8 символов" : "Need at least 8 characters";
  }
  if (pw.size() > kHubPasswordMax) {
    return ru ? "Слишком длинный" : "Password too long";
  }
  bool lower = false, upper = false, digit = false, special = false;
  for (unsigned char c : pw) {
    if (c < 32 || c > 126) {
      return ru ? "Только латиница / ASCII" : "Printable ASCII only";
    }
    if (c >= 'a' && c <= 'z')
      lower = true;
    else if (c >= 'A' && c <= 'Z')
      upper = true;
    else if (c >= '0' && c <= '9')
      digit = true;
    else
      special = true;
  }
  if (!lower)
    return ru ? "Нужна строчная буква (a-z)" : "Need a lowercase letter";
  if (!upper)
    return ru ? "Нужна ЗАГЛАВНАЯ (A-Z) — Shift" : "Need an UPPERCASE letter (Shift)";
  if (!digit)
    return ru ? "Нужна цифра" : "Need a digit";
  if (!special)
    return ru ? "Нужен символ (!@#…)" : "Need a symbol (!@#…)";
  if (pw == "Password1!" || pw == "Passw0rd!" || pw == "Admin123!") {
    return ru ? "Слишком простой пароль" : "Password too common";
  }
  std::string err;
  if (!ValidHubPassword(pw, &err)) {
    return ru ? "Пароль не принят" : err;
  }
  return {};
}

bool GoBack(HubOobeUi* ui, const std::string& root) {
  if (!ui)
    return false;
  ui->field_error.clear();
  switch (ui->step) {
    case HubOobeStep::Network:
      ui->step = HubOobeStep::Language;
      break;
    case HubOobeStep::Sphere:
      ui->step = HubOobeStep::Network;
      HubOobeUiRefreshScan(ui, root);
      break;
    case HubOobeStep::Role:
      ui->step = HubOobeStep::Sphere;
      break;
    case HubOobeStep::SiteName:
      ui->step = HubOobeStep::Role;
      break;
    case HubOobeStep::Password:
      if (ui->password_focus == 1 || !ui->password_confirm.empty()) {
        Scrub(&ui->password_confirm);
        ui->password_focus = 0;
        ui->password_first = true;
        ui->osk_shift = false;
        SyncStatus(ui);
        return true;
      }
      Scrub(&ui->password);
      Scrub(&ui->password_confirm);
      ui->password_focus = 0;
      ui->osk_shift = false;
      ui->step = HubOobeStep::SiteName;
      break;
    case HubOobeStep::Login:
      Scrub(&ui->login_password);
      ui->login_error = false;
      return true;
    default:
      return false;
  }
  SyncStatus(ui);
  return true;
}

bool FinishKeys(HubOobeUi* ui, const std::string& root) {
  HubClaimInput in;
  in.lang = ui->lang;
  in.hub_name = ui->hub_name;
  in.owner_pin = ui->password;
  in.wifi_ssid = ui->wifi_ssid;
  in.domain = ui->domain.empty() ? "game_club" : ui->domain;
  in.seed_packages_dir = ui->seed_packages_dir;
  in.packaged_bin = ui->packaged_bin;
  std::string err;
  std::vector<std::string> shares;
  if (!CompleteHubClaim(root, in, &err, &shares)) {
    Scrub(&ui->password);
    Scrub(&ui->password_confirm);
    for (auto& s : shares)
      Scrub(&s);
    // Not a typing/mismatch error — claim/setup failed after passwords matched.
    const bool ru = ui->lang == "ru";
    ui->field_error = err.empty() ? (ru ? "Ошибка настройки хаба" : "Hub setup failed") : err;
    ui->status = ui->field_error;
    ui->step = HubOobeStep::Password;
    ui->password_focus = 0;
    ui->password_first = true;
    ui->login_shake = 1.0;
    return true;
  }
  Scrub(&ui->password);
  Scrub(&ui->password_confirm);
  ui->login_password.clear();
  ui->field_error.clear();
  for (auto& s : ui->recovery_shares)
    Scrub(&s);
  ui->recovery_shares = std::move(shares);
  ui->recovery_view_index = 0;
  ui->recovery_seen_mask = 0;
  if (!ui->recovery_shares.empty())
    ui->recovery_seen_mask = 1u;
  ui->step = HubOobeStep::Recovery;
  SyncStatus(ui);
  return true;
}

bool LetterUpper(HubOobeUi* ui, bool shift_mod) {
  const bool up = (shift_mod || (ui && ui->osk_shift)) ^ (ui && ui->caps_lock);
  return up;
}

bool AppendKey(std::string* field, HubOobeUi* ui, uint32_t linux_code, bool shift) {
  size_t lim = kHubPasswordMax;
  if (ui && ui->step == HubOobeStep::Login && ui->recovery_entry && ui->recovery_phase == 0) {
    lim = 72;
  }
  if (!field || field->size() >= lim)
    return false;
  char ch = 0;
  const bool up = LetterUpper(ui, shift);
  if (linux_code >= 2 && linux_code <= 10) {
    const char* dig = shift || (ui && ui->osk_shift) ? "!@#$%^&*(" : "123456789";
    ch = dig[linux_code - 2];
  } else if (linux_code == 11) {
    ch = (shift || (ui && ui->osk_shift)) ? ')' : '0';
  } else if (linux_code >= 16 && linux_code <= 25) {
    const char* row = "qwertyuiop";
    ch = row[linux_code - 16];
    if (up)
      ch = static_cast<char>(ch - 'a' + 'A');
  } else if (linux_code >= 30 && linux_code <= 38) {
    const char* row = "asdfghjkl";
    ch = row[linux_code - 30];
    if (up)
      ch = static_cast<char>(ch - 'a' + 'A');
  } else if (linux_code >= 44 && linux_code <= 50) {
    const char* row = "zxcvbnm";
    ch = row[linux_code - 44];
    if (up)
      ch = static_cast<char>(ch - 'a' + 'A');
  } else if (linux_code == 12) {
    ch = (shift || (ui && ui->osk_shift)) ? '_' : '-';
  } else if (linux_code == 13) {
    ch = (shift || (ui && ui->osk_shift)) ? '+' : '=';
  } else if (linux_code == 26) {
    ch = (shift || (ui && ui->osk_shift)) ? '{' : '[';
  } else if (linux_code == 27) {
    ch = (shift || (ui && ui->osk_shift)) ? '}' : ']';
  } else if (linux_code == 39) {
    ch = (shift || (ui && ui->osk_shift)) ? ':' : ';';
  } else if (linux_code == 40) {
    ch = (shift || (ui && ui->osk_shift)) ? '"' : '\'';
  } else if (linux_code == 41) {
    ch = (shift || (ui && ui->osk_shift)) ? '~' : '`';
  } else if (linux_code == 43) {
    ch = (shift || (ui && ui->osk_shift)) ? '|' : '\\';
  } else if (linux_code == 51) {
    ch = (shift || (ui && ui->osk_shift)) ? '<' : ',';
  } else if (linux_code == 52) {
    ch = (shift || (ui && ui->osk_shift)) ? '>' : '.';
  } else if (linux_code == 53) {
    ch = (shift || (ui && ui->osk_shift)) ? '?' : '/';
  } else if (linux_code == 57) {
    ch = ' ';
  }
  if (!ch)
    return false;
  *field += ch;
  if (ui && ui->osk_shift && ch != ' ')
    ui->osk_shift = false;
  if (ui)
    ui->field_error.clear();
  return true;
}

void PlaceNav(HubOobeLayout* L, double y) {
  L->back_y = y;
  L->next_y = y;
  L->back_x = L->cx - 12.0 - L->back_w;
  L->next_x = L->cx + 12.0;
  L->cont_x = L->next_x;
  L->cont_y = y;
  L->cont_w = L->next_w;
  L->cont_h = L->next_h;
}

struct OskKey {
  std::string label;
  char ch = 0;  // 0 = special
  enum class Kind { Char, Shift, Backspace, Space } kind = Kind::Char;
  double x = 0, y = 0, w = 0, h = 0;
};

std::vector<OskKey> BuildOsk(const HubOobeLayout& L, bool shift_lit, bool caps, bool russian) {
  // Letters: Shift XOR Caps (same as LetterUpper / hardware AppendKey).
  // Digits/symbols: Shift latch only (Caps does not affect them).
  // Russian rows are UTF-8 syllables — emit label only (no Latin ch).
  const bool letter_up = shift_lit ^ caps;
  const char* const* rows = russian ? kHubOskRowsRu : kHubOskRows;
  std::vector<OskKey> keys;
  for (int r = 0; r < kHubOskRowCount; ++r) {
    const char* row = rows[r];
    const double y = L.osk_y0 + static_cast<double>(r) * L.osk_row_h;
    if (r < 4) {
      // Digits row uses shifted symbols while Shift is latched.
      if (r == 0 && shift_lit) {
        row = "!@#$%^&*()";
      }
      if (russian && r >= 1) {
        // UTF-8 Cyrillic glyphs as labels; hardware path preferred for passwords.
        std::string s(row);
        // Count UTF-8 characters (assume well-formed 2-byte Cyrillic).
        std::vector<std::string> glyphs;
        for (size_t i = 0; i < s.size();) {
          if ((static_cast<unsigned char>(s[i]) & 0x80) == 0) {
            glyphs.emplace_back(1, s[i]);
            ++i;
          } else if (i + 1 < s.size()) {
            glyphs.push_back(s.substr(i, 2));
            i += 2;
          } else {
            break;
          }
        }
        const int n = static_cast<int>(glyphs.size());
        const double total = static_cast<double>(n) * L.osk_key_w +
                             static_cast<double>(std::max(0, n - 1)) * L.osk_gap;
        double x = L.cx - total / 2.0;
        for (int i = 0; i < n; ++i) {
          OskKey k;
          k.ch = 0;
          k.label = glyphs[static_cast<size_t>(i)];
          k.kind = OskKey::Kind::Char;
          k.x = x;
          k.y = y;
          k.w = L.osk_key_w;
          k.h = L.osk_key_h;
          keys.push_back(k);
          x += L.osk_key_w + L.osk_gap;
        }
        continue;
      }
      const int n = static_cast<int>(std::strlen(row));
      const double total =
          static_cast<double>(n) * L.osk_key_w + static_cast<double>(n - 1) * L.osk_gap;
      double x = L.cx - total / 2.0;
      for (int i = 0; i < n; ++i) {
        OskKey k;
        char c = row[i];
        if (c >= 'a' && c <= 'z' && letter_up) {
          c = static_cast<char>(c - 'a' + 'A');
        }
        k.ch = c;
        k.label.assign(1, c);
        k.kind = OskKey::Kind::Char;
        k.x = x;
        k.y = y;
        k.w = L.osk_key_w;
        k.h = L.osk_key_h;
        keys.push_back(k);
        x += L.osk_key_w + L.osk_gap;
      }
    } else {
      // Sh | Sp | Bk | .-_
      const char* parts[] = {"Sh", "Sp", "Bk", ".", "-", "_"};
      const int n = 6;
      const double widths[] = {56, 120, 56, 34, 34, 34};
      double total = 0;
      for (int i = 0; i < n; ++i)
        total += widths[i] + (i ? L.osk_gap : 0);
      double x = L.cx - total / 2.0;
      for (int i = 0; i < n; ++i) {
        OskKey k;
        k.x = x;
        k.y = y;
        k.w = widths[i];
        k.h = L.osk_key_h;
        k.label = parts[i];
        if (i == 0) {
          k.kind = OskKey::Kind::Shift;
        } else if (i == 1) {
          k.kind = OskKey::Kind::Space;
          k.ch = ' ';
        } else if (i == 2) {
          k.kind = OskKey::Kind::Backspace;
        } else {
          k.kind = OskKey::Kind::Char;
          k.ch = parts[i][0];
        }
        keys.push_back(k);
        x += widths[i] + L.osk_gap;
      }
    }
  }
  return keys;
}

bool HitOsk(HubOobeUi* ui, const HubOobeLayout& L, double x, double y) {
  if (!ui)
    return false;
  const bool ru_osk = ui->lang == "ru";
  auto keys = BuildOsk(L, ui->osk_shift, ui->caps_lock, ru_osk);
  for (const auto& k : keys) {
    if (!Hit(x, y, k.x, k.y, k.w, k.h))
      continue;
    std::string* field = ActiveField(ui);
    if (!field)
      return false;
    if (k.kind == OskKey::Kind::Shift) {
      ui->osk_shift = !ui->osk_shift;
      return true;
    }
    if (k.kind == OskKey::Kind::Backspace) {
      if (!field->empty())
        field->pop_back();
      ui->field_error.clear();
      ui->login_error = false;
      return true;
    }
    if (k.kind == OskKey::Kind::Space || k.kind == OskKey::Kind::Char) {
      return HubOobeUiAppendChar(ui, k.ch);
    }
  }
  return false;
}

}  // namespace

std::string FormatRecoveryDisplay(std::string_view secret) {
  std::string out;
  out.reserve(secret.size() + secret.size() / 4 + 1);
  for (size_t i = 0; i < secret.size(); ++i) {
    if (i && (i % 4) == 0)
      out.push_back('-');
    out.push_back(secret[i]);
  }
  return out;
}

std::string FormatEncodedRecoveryShare(std::string_view encoded) {
  if (encoded.size() < 2)
    return {};
  const uint8_t idx = static_cast<uint8_t>(encoded[0] - '0');
  if (idx < 1 || idx > 5)
    return FormatRecoveryDisplay(encoded);
  return plna::harden::FormatRecoveryShareDisplay(idx, encoded.substr(1));
}

HubOobeLayout HubOobeMakeLayout(int width, HubOobeStep step) {
  HubOobeLayout L;
  if (width < 640)
    width = 960;
  L.cx = width / 2.0;
  L.en_x = L.cx - L.lang_gap / 2.0 - L.lang_w;
  L.ru_x = L.cx + L.lang_gap / 2.0;
  L.offline_x = L.cx - L.offline_w / 2.0;
  L.list_x = L.cx - L.list_w / 2.0;
  L.list_frame_h = static_cast<double>(kHubWifiVisible) * (L.list_h + L.list_gap) - L.list_gap;
  L.scroll_y = L.list_y0 + L.list_frame_h + 10;
  L.scroll_up_x = L.cx - L.scroll_w - 8;
  L.scroll_dn_x = L.cx + 8;
  L.field_x = L.cx - L.field_w / 2.0;
  L.toggle_x = L.cx - L.toggle_w - 8;
  L.clear_x = L.cx + 8;
  L.clear_y = L.toggle_y;
  L.profile_x = L.cx - L.profile_w / 2.0;

  if (step == HubOobeStep::Password || step == HubOobeStep::Login) {
    // Hardware keyboard only — no OSK / Hide / Clear chrome.
    L.title_y = 200;
    L.field_y = 248;
    L.confirm_y = L.field_y + L.field_h + 14;
    L.login_y = L.field_y;
    L.toggle_y = L.confirm_y + L.field_h + 16;
    L.clear_y = L.toggle_y;
    L.osk_y0 = L.toggle_y;
    const double nav_anchor = (step == HubOobeStep::Password) ? (L.confirm_y + L.field_h + 28)
                                                              : (L.login_y + L.field_h + 36);
    PlaceNav(&L, nav_anchor);
    L.login_btn_y = L.next_y;
    return L;
  }

  if (step == HubOobeStep::Recovery) {
    L.title_y = 150;
    PlaceNav(&L, 455);
    L.next_x = L.cx - L.next_w / 2.0;
    L.back_x = L.cx - L.next_w - L.back_w / 2.0 - 8;
    L.back_y = L.next_y;  // Prev share
    return L;
  }

  double nav_y = 400;
  if (step == HubOobeStep::Network) {
    nav_y = L.scroll_y + L.scroll_h + 16;
  } else if (step == HubOobeStep::Sphere || step == HubOobeStep::Role ||
             step == HubOobeStep::SiteName) {
    nav_y = L.profile_y0 + 4.0 * (L.profile_h + L.profile_gap) + 8;
  } else if (step == HubOobeStep::Language) {
    nav_y = L.cont_y;
  }
  PlaceNav(&L, nav_y);
  if (step == HubOobeStep::Language) {
    L.cont_x = L.cx - L.cont_w / 2.0;
    L.next_x = L.cont_x;
  }
  return L;
}

int HubOobeStepIndex(HubOobeStep s) {
  switch (s) {
    case HubOobeStep::Language:
      return 0;
    case HubOobeStep::Network:
      return 1;
    case HubOobeStep::Sphere:
      return 2;
    case HubOobeStep::Role:
      return 3;
    case HubOobeStep::SiteName:
      return 4;
    case HubOobeStep::Password:
    case HubOobeStep::Keys:
    case HubOobeStep::Recovery:
      return 5;
    case HubOobeStep::Login:
    case HubOobeStep::Splash:
    case HubOobeStep::Done:
      return 6;
  }
  return 0;
}

int HubOobeSphereCount() {
  return kSphereCount;
}

const char* HubOobeSphereLabel(const HubOobeUi& ui, int index) {
  if (index < 0 || index >= kSphereCount)
    return "";
  return ui.lang == "ru" ? kSpheres[index].label_ru : kSpheres[index].label_en;
}

int HubOobeRoleChipCount(const HubOobeUi& ui) {
  std::vector<RoleOpt> roles;
  RolesForDomain(ui.domain, &roles);
  return static_cast<int>(roles.size());
}

const char* HubOobeRoleChipLabel(const HubOobeUi& ui, int index) {
  std::vector<RoleOpt> roles;
  RolesForDomain(ui.domain, &roles);
  if (index < 0 || index >= static_cast<int>(roles.size()))
    return "";
  return ui.lang == "ru" ? roles[static_cast<size_t>(index)].label_ru
                         : roles[static_cast<size_t>(index)].label_en;
}

bool HubOobeRoleChipClaimable(const HubOobeUi& ui, int index) {
  std::vector<RoleOpt> roles;
  RolesForDomain(ui.domain, &roles);
  if (index < 0 || index >= static_cast<int>(roles.size()))
    return false;
  return roles[static_cast<size_t>(index)].claimable;
}

int HubOobeNamePresetCount(const HubOobeUi& ui) {
  std::vector<const char*> names;
  NamePresetsForDomain(ui.domain, &names);
  return static_cast<int>(names.size());
}

const char* HubOobeNamePresetLabel(const HubOobeUi& ui, int index) {
  std::vector<const char*> names;
  NamePresetsForDomain(ui.domain, &names);
  if (index < 0 || index >= static_cast<int>(names.size()))
    return "";
  return names[static_cast<size_t>(index)];
}

const char* HubOobeTitle(const HubOobeUi& ui) {
  const bool ru = ui.lang == "ru";
  switch (ui.step) {
    case HubOobeStep::Language:
      return ru ? "Выберите язык" : "Select language";
    case HubOobeStep::Network:
      return ru ? "Сеть" : "Network";
    case HubOobeStep::Sphere:
      return ru ? "Выберите сферу" : "Choose sphere";
    case HubOobeStep::Role:
      return ru ? "Выберите роль" : "Choose role";
    case HubOobeStep::SiteName:
      return ru ? "Имя сайта" : "Site name";
    case HubOobeStep::Password:
      return ru ? "Пароль владельца" : "Owner password";
    case HubOobeStep::Keys:
      return ru ? "Ключи безопасности" : "Security keys";
    case HubOobeStep::Recovery:
      return ru ? "Куски восстановления (3 из 5)" : "Recovery shares (3-of-5)";
    case HubOobeStep::Login:
      return ui.recovery_entry ? (ru ? "Восстановление" : "Account recovery")
                               : (ru ? "Вход" : "Sign in");
    case HubOobeStep::Splash:
      return ru ? "Добро пожаловать в PLNA OS" : "Welcome to PLNA OS";
    case HubOobeStep::Done:
      return "";
  }
  return "Select language";
}

void HubOobeUiRefreshScan(HubOobeUi* ui, const std::string& root) {
  if (!ui)
    return;
  ui->wifi_scanning = true;
  ui->wifi_scan = ScanWifiViaNetd(root, &ui->wifi_scan_source);
  ui->wifi_scanning = false;
  ui->wifi_scroll = 0;
  ClampWifiScroll(ui);
}

void HubOobeUiInit(HubOobeUi* ui, const std::string& root) {
  if (!ui)
    return;
  *ui = HubOobeUi{};
  ui->open = true;
  ui->lang = "en";
  ui->show_password = false;
  ui->show_login = false;
  HubOobeUiRefreshScan(ui, root);
  SyncStatus(ui);
}

bool HubOobeUiAppendChar(HubOobeUi* ui, char ch) {
  if (!ui || !ch)
    return false;
  std::string* field = ActiveField(ui);
  if (!field)
    return false;
  const size_t lim =
      (ui->step == HubOobeStep::Login && ui->recovery_entry && ui->recovery_phase == 0)
          ? 40
          : kHubPasswordMax;
  if (field->size() >= lim)
    return false;
  *field += ch;
  if (ui->osk_shift && ch != ' ')
    ui->osk_shift = false;
  ui->field_error.clear();
  ui->login_error = false;
  return true;
}

bool HubOobeUiTick(HubOobeUi* ui) {
  if (!ui || !ui->open || ui->done)
    return false;
  bool dirty = false;
  if (ui->password_confirm_gate > 0) {
    --ui->password_confirm_gate;
    dirty = true;
  }
  if (ui->login_shake > 0) {
    ui->login_shake -= 0.15;
    if (ui->login_shake < 0)
      ui->login_shake = 0;
    dirty = true;
  }
  if (ui->step == HubOobeStep::Splash) {
    if (std::chrono::steady_clock::now() >= ui->splash_until) {
      ui->done = true;
      ui->go_dashboard = true;
      ui->step = HubOobeStep::Done;
      ui->open = false;
      Scrub(&ui->password);
      Scrub(&ui->login_password);
      return true;
    }
    return true;
  }
  return dirty;
}

bool HubOobeUiScroll(HubOobeUi* ui, int discrete_steps) {
  if (!ui || ui->step != HubOobeStep::Network)
    return false;
  if (discrete_steps == 0)
    return false;
  ui->wifi_scroll += discrete_steps;
  ClampWifiScroll(ui);
  return true;
}

bool ClickLanguage(
    HubOobeUi* ui, const std::string& root, double x, double y, const HubOobeLayout& L) {
  if (Hit(x, y, L.en_x, L.lang_y, L.lang_w, L.lang_h)) {
    ui->lang = "en";
    SyncStatus(ui);
    return true;
  }
  if (Hit(x, y, L.ru_x, L.lang_y, L.lang_w, L.lang_h)) {
    ui->lang = "ru";
    SyncStatus(ui);
    return true;
  }
  if (Hit(x, y, L.cont_x, L.cont_y, L.cont_w, L.cont_h)) {
    ui->step = HubOobeStep::Network;
    HubOobeUiRefreshScan(ui, root);
    SyncStatus(ui);
    return true;
  }
  return false;
}

bool ClickNetwork(
    HubOobeUi* ui, const std::string& root, double x, double y, const HubOobeLayout& L) {
  if (Hit(x, y, L.offline_x, L.offline_y, L.offline_w, L.offline_h)) {
    ui->wifi_ssid.clear();
    ui->wifi_index = -1;
    std::string err;
    ClearPreferredWifi(root, &err);  // drop stale preferred after prior tap
    ui->step = HubOobeStep::Sphere;
    SyncStatus(ui);
    return true;
  }
  if (Hit(x, y, L.scroll_up_x, L.scroll_y, L.scroll_w, L.scroll_h)) {
    ui->wifi_scroll -= 1;
    ClampWifiScroll(ui);
    return true;
  }
  if (Hit(x, y, L.scroll_dn_x, L.scroll_y, L.scroll_w, L.scroll_h)) {
    ui->wifi_scroll += 1;
    ClampWifiScroll(ui);
    return true;
  }
  const int n = static_cast<int>(ui->wifi_scan.size());
  for (int row = 0; row < kHubWifiVisible; ++row) {
    const int idx = ui->wifi_scroll + row;
    if (idx < 0 || idx >= n)
      break;
    const double top = L.list_y0 + static_cast<double>(row) * (L.list_h + L.list_gap);
    if (Hit(x, y, L.list_x, top, L.list_w, L.list_h)) {
      ui->wifi_index = idx;
      ui->wifi_ssid = ui->wifi_scan[static_cast<size_t>(idx)].ssid;
      std::string err;
      if (!PersistPreferredWifi(root, ui->wifi_ssid, &err)) {
        ui->status = err.empty() ? "DENIED: wifi profile" : err;
        return true;
      }
      if (!ConnectWifiViaNetd(root, ui->wifi_ssid, &err)) {
        ui->status = err.empty() ? "DENIED: wifi connect" : err;
        return true;
      }
      ui->step = HubOobeStep::Sphere;
      SyncStatus(ui);
      return true;
    }
  }
  if (Hit(x, y, L.list_x, L.list_y0, L.list_w, L.list_frame_h)) {
    HubOobeUiRefreshScan(ui, root);
    return true;
  }
  return false;
}

bool ClickSphere(HubOobeUi* ui, double x, double y, const HubOobeLayout& L) {
  for (int i = 0; i < kSphereCount; ++i) {
    const double top = L.profile_y0 + static_cast<double>(i) * (L.profile_h + L.profile_gap);
    if (Hit(x, y, L.profile_x, top, L.profile_w, L.profile_h)) {
      ui->sphere_index = i;
      ui->domain = kSpheres[i].id;
      ui->role_index = 0;
      ui->device_role = "site.hub";
      ui->step = HubOobeStep::Role;
      ui->field_error.clear();
      SyncStatus(ui);
      return true;
    }
  }
  return false;
}

bool ClickRole(HubOobeUi* ui, double x, double y, const HubOobeLayout& L) {
  std::vector<RoleOpt> roles;
  RolesForDomain(ui->domain, &roles);
  for (int i = 0; i < static_cast<int>(roles.size()); ++i) {
    const double top = L.profile_y0 + static_cast<double>(i) * (L.profile_h + L.profile_gap);
    if (!Hit(x, y, L.profile_x, top, L.profile_w, L.profile_h))
      continue;
    const auto& r = roles[static_cast<size_t>(i)];
    if (!r.claimable)
      continue;
    ui->role_index = i;
    ui->device_role = r.id ? r.id : "site.hub";
    std::vector<const char*> names;
    NamePresetsForDomain(ui->domain, &names);
    ui->name_index = 0;
    ui->hub_name = names.empty() ? "PLNA Hub" : names[0];
    ui->step = HubOobeStep::SiteName;
    SyncStatus(ui);
    return true;
  }
  return false;
}

bool ClickSiteName(HubOobeUi* ui, double x, double y, const HubOobeLayout& L) {
  std::vector<const char*> names;
  NamePresetsForDomain(ui->domain, &names);
  for (int i = 0; i < static_cast<int>(names.size()); ++i) {
    const double top = L.profile_y0 + static_cast<double>(i) * (L.profile_h + L.profile_gap);
    if (Hit(x, y, L.profile_x, top, L.profile_w, L.profile_h)) {
      ui->name_index = i;
      ui->hub_name = names[static_cast<size_t>(i)];
      ui->step = HubOobeStep::Password;
      ui->password_focus = 0;
      ui->password_first = true;
      ui->show_password = false;
      ui->osk_shift = false;
      ui->field_error.clear();
      Scrub(&ui->password);
      Scrub(&ui->password_confirm);
      SyncStatus(ui);
      return true;
    }
  }
  return false;
}

bool ClickPassword(
    HubOobeUi* ui, const std::string& root, double x, double y, const HubOobeLayout& L, bool ru) {
  if (Hit(x, y, L.field_x, L.field_y, L.field_w, L.field_h)) {
    ui->password_focus = 0;
    ui->password_first = true;
    ui->field_error.clear();
    return true;
  }
  if (Hit(x, y, L.field_x, L.confirm_y, L.field_w, L.field_h)) {
    ui->password_focus = 1;
    ui->password_first = false;
    ui->field_error.clear();
    return true;
  }
  if (Hit(x, y, L.next_x, L.next_y, L.next_w, L.next_h)) {
    if (ui->password_confirm_gate > 0)
      return true;
    const std::string why = PasswordRejectReason(ui->password, ru);
    if (!why.empty()) {
      ui->password_focus = 0;
      ui->password_first = true;
      ui->field_error = why;
      ui->status = why;
      ui->login_shake = 1.0;
      return true;
    }
    if (ui->password_confirm.empty()) {
      ui->password_focus = 1;
      ui->password_first = false;
      ui->field_error =
          ru ? "Подтвердите пароль во втором поле" : "Confirm the password in the second field";
      ui->status = ui->field_error;
      ui->login_shake = 1.0;
      return true;
    }
    if (ui->password != ui->password_confirm) {
      ui->field_error = ru ? "Пароли не совпали — исправьте подтверждение"
                           : "Passwords do not match — fix confirmation";
      ui->status = ui->field_error;
      Scrub(&ui->password_confirm);
      ui->password_focus = 1;
      ui->password_first = false;
      ui->osk_shift = false;
      ui->password_confirm_gate = 8;
      ui->login_shake = 1.0;
      SyncStatus(ui);
      return true;
    }
    ui->field_error.clear();
    ui->password_confirm_gate = 0;
    ui->step = HubOobeStep::Keys;
    return FinishKeys(ui, root);
  }
  return false;
}

bool ClickRecovery(HubOobeUi* ui, double x, double y, const HubOobeLayout& L, bool ru) {
  const int n = static_cast<int>(ui->recovery_shares.size());
  // Prev share (Back chip).
  if (Hit(x, y, L.back_x, L.back_y, L.back_w, L.back_h) && n > 0) {
    if (ui->recovery_view_index > 0) {
      --ui->recovery_view_index;
      ui->recovery_seen_mask |= static_cast<uint8_t>(1u << ui->recovery_view_index);
    }
    return true;
  }
  if (Hit(x, y, L.next_x, L.next_y, L.next_w, L.next_h)) {
    if (n <= 0) {
      ui->step = HubOobeStep::Login;
      SyncStatus(ui);
      return true;
    }
    // Advance through shares 1..5; Continue only after all viewed.
    if (ui->recovery_view_index + 1 < n) {
      ++ui->recovery_view_index;
      ui->recovery_seen_mask |= static_cast<uint8_t>(1u << ui->recovery_view_index);
      return true;
    }
    const uint8_t need = static_cast<uint8_t>((1u << n) - 1u);  // n<=5 → low bits
    if ((ui->recovery_seen_mask & need) != need) {
      ui->field_error = ru ? "Пролистайте все 5 кусков" : "View all 5 shares first";
      ui->login_shake = 1.0;
      return true;
    }
    for (auto& s : ui->recovery_shares)
      Scrub(&s);
    ui->recovery_shares.clear();
    ui->recovery_view_index = 0;
    ui->recovery_seen_mask = 0;
    ui->field_error.clear();
    ui->step = HubOobeStep::Login;
    SyncStatus(ui);
    return true;
  }
  return false;
}

// Login + Shamir recovery entry: CheckOwnerPin / RecoverOwnerPinFromShares (fail closed).
bool ClickLogin(
    HubOobeUi* ui, const std::string& root, double x, double y, const HubOobeLayout& L, bool ru) {
  if (ui->recovery_entry) {
    if (ui->recovery_share_inputs.size() < 3) {
      ui->recovery_share_inputs.resize(3);
    }
    if (Hit(x, y, L.clear_x, L.clear_y, L.clear_w, L.clear_h)) {
      if (auto* f = ActiveField(ui))
        Scrub(f);
      ui->field_error.clear();
      return true;
    }
    if (HitOsk(ui, L, x, y))
      return true;
    if (Hit(x, y, L.next_x, L.login_btn_y, L.next_w, L.next_h)) {
      if (ui->recovery_phase == 0) {
        auto& cur = ui->recovery_share_inputs[static_cast<size_t>(ui->recovery_share_slot)];
        uint8_t idx = 0;
        std::string body;
        auto pr = plna::harden::ParseRecoveryShare(cur, &idx, &body);
        Scrub(&body);
        if (!pr.ok) {
          ui->field_error = ru ? "Кусок неверный" : (pr.error.empty() ? "Bad share" : pr.error);
          ui->login_shake = 1.0;
          return true;
        }
        // Reject duplicate indices among already-entered slots.
        for (int i = 0; i < ui->recovery_share_slot; ++i) {
          uint8_t oidx = 0;
          std::string obody;
          auto op = plna::harden::ParseRecoveryShare(
              ui->recovery_share_inputs[static_cast<size_t>(i)], &oidx, &obody);
          Scrub(&obody);
          if (op.ok && oidx == idx) {
            ui->field_error = ru ? "Куски с одним номером" : "Duplicate share index";
            ui->login_shake = 1.0;
            return true;
          }
        }
        if (ui->recovery_share_slot < 2) {
          ++ui->recovery_share_slot;
          ui->field_error.clear();
          SyncStatus(ui);
          return true;
        }
        ui->recovery_phase = 1;
        ui->field_error.clear();
        SyncStatus(ui);
        return true;
      }
      if (ui->recovery_phase == 1) {
        const std::string why = PasswordRejectReason(ui->recovery_new_pin, ru);
        if (!why.empty()) {
          ui->field_error = why;
          ui->login_shake = 1.0;
          return true;
        }
        ui->recovery_phase = 2;
        Scrub(&ui->recovery_new_confirm);
        ui->field_error.clear();
        return true;
      }
      if (ui->recovery_new_pin != ui->recovery_new_confirm) {
        ui->field_error = ru ? "Пароли не совпали — начните снова" : "Mismatch — start over";
        ui->login_shake = 1.0;
        Scrub(&ui->recovery_new_pin);
        Scrub(&ui->recovery_new_confirm);
        ui->osk_shift = false;
        ui->recovery_phase = 1;
        return true;
      }
      auto r = plna::harden::RecoverOwnerPinFromShares(
          root, ui->recovery_share_inputs, ui->recovery_new_pin);
      if (!r.ok) {
        ui->field_error = ru ? "Куски не приняты" : (r.error.empty() ? "Recovery failed" : r.error);
        ui->login_shake = 1.0;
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
      // One-shot burn: remint new 3-of-5 and force custody again.
      std::vector<std::string> fresh;
      auto mint = plna::harden::MintRecoveryShares(root, &fresh);
      ui->recovery_entry = false;
      ui->recovery_phase = 0;
      ui->recovery_share_slot = 0;
      ui->f2_streak = 0;
      ui->field_error.clear();
      if (mint.ok && fresh.size() == static_cast<size_t>(plna::harden::kRecoveryShareCount)) {
        for (auto& s : ui->recovery_shares)
          Scrub(&s);
        ui->recovery_shares = std::move(fresh);
        ui->recovery_view_index = 0;
        ui->recovery_seen_mask = 1u;
        ui->step = HubOobeStep::Recovery;
        ui->status = ru ? "Новые куски — сохраните снова" : "New shares — save again";
      } else {
        // Fail closed: do not advance to Login without fresh custody.
        for (auto& s : fresh)
          Scrub(&s);
        auto retry = plna::harden::MintRecoveryShares(root, &fresh);
        if (retry.ok && fresh.size() == static_cast<size_t>(plna::harden::kRecoveryShareCount)) {
          ui->recovery_shares = std::move(fresh);
          ui->recovery_view_index = 0;
          ui->recovery_seen_mask = 1u;
          ui->step = HubOobeStep::Recovery;
          ui->status = ru ? "Новые куски — сохраните снова" : "New shares — save again";
        } else {
          for (auto& s : fresh)
            Scrub(&s);
          ui->field_error = ru ? "Пароль сброшен; куски не созданы — F2×5"
                               : "PIN reset; remint failed — use F2×5";
          ui->status = ui->field_error;
        }
      }
      SyncStatus(ui);
      return true;
    }
    if (Hit(x, y, L.back_x, L.back_y, L.back_w, L.back_h)) {
      if (ui->recovery_phase == 0 && ui->recovery_share_slot > 0) {
        --ui->recovery_share_slot;
        ui->field_error.clear();
        return true;
      }
      for (auto& s : ui->recovery_share_inputs)
        Scrub(&s);
      Scrub(&ui->recovery_new_pin);
      Scrub(&ui->recovery_new_confirm);
      ui->recovery_entry = false;
      ui->recovery_phase = 0;
      ui->recovery_share_slot = 0;
      ui->f2_streak = 0;
      ui->field_error.clear();
      SyncStatus(ui);
      return true;
    }
    return false;
  }
  if (Hit(x, y, L.next_x, L.login_btn_y, L.next_w, L.next_h)) {
    auto r = plna::harden::CheckOwnerPin(root, ui->login_password);
    if (!r.ok) {
      ui->login_error = true;
      ui->login_shake = 1.0;
      if (r.error.find("not configured") != std::string::npos ||
          r.error.find("salt") != std::string::npos) {
        ui->field_error = ru ? "Пароль не настроен" : "Password not configured";
      } else {
        ui->field_error = ru ? "Неверный пароль" : "Wrong password";
      }
      ui->status = ui->field_error;
      Scrub(&ui->login_password);
      return true;
    }
    ui->login_error = false;
    ui->field_error.clear();
    Scrub(&ui->login_password);
    Scrub(&ui->password);
    ui->step = HubOobeStep::Splash;
    ui->splash_until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    SyncStatus(ui);
    return true;
  }
  return false;
}

bool HubOobeUiClick(HubOobeUi* ui, const std::string& root, double x, double y, int width) {
  if (!ui || !ui->open || ui->done)
    return false;
  if (ui->step == HubOobeStep::Splash || ui->step == HubOobeStep::Keys)
    return false;
  const HubOobeLayout L = HubOobeMakeLayout(width, ui->step);
  const bool ru = ui->lang == "ru";
  if (ui->step != HubOobeStep::Language && Hit(x, y, L.back_x, L.back_y, L.back_w, L.back_h))
    return GoBack(ui, root);
  switch (ui->step) {
    case HubOobeStep::Language:
      return ClickLanguage(ui, root, x, y, L);
    case HubOobeStep::Network:
      return ClickNetwork(ui, root, x, y, L);
    case HubOobeStep::Sphere:
      return ClickSphere(ui, x, y, L);
    case HubOobeStep::Role:
      return ClickRole(ui, x, y, L);
    case HubOobeStep::SiteName:
      return ClickSiteName(ui, x, y, L);
    case HubOobeStep::Password:
      return ClickPassword(ui, root, x, y, L, ru);
    case HubOobeStep::Recovery:
      return ClickRecovery(ui, x, y, L, ru);
    case HubOobeStep::Login:
      return ClickLogin(ui, root, x, y, L, ru);
    default:
      return false;
  }
}

bool HubOobeUiKey(HubOobeUi* ui,
                  const std::string& root,
                  uint32_t linux_code,
                  bool shift,
                  std::string_view text) {
  if (!ui || !ui->open || ui->done)
    return false;
  if (ui->step == HubOobeStep::Splash)
    return false;

  if (linux_code == 58) {  // CapsLock
    ui->caps_lock = !ui->caps_lock;
    return true;
  }
  // F2×5 on Login → recovery entry (obscurity is UX only; secret is the code).
  if (linux_code == 60 && ui->step == HubOobeStep::Login && !ui->recovery_entry) {
    ++ui->f2_streak;
    if (ui->f2_streak >= 5) {
      ui->f2_streak = 0;
      if (!plna::harden::RecoverySecretConfigured(root)) {
        ui->field_error = ui->lang == "ru" ? "Recovery не настроен" : "Recovery not configured";
        ui->login_shake = 1.0;
        return true;
      }
      ui->recovery_entry = true;
      ui->recovery_phase = 0;
      ui->recovery_share_slot = 0;
      Scrub(&ui->login_password);
      ui->recovery_share_inputs.assign(3, {});
      Scrub(&ui->recovery_new_pin);
      Scrub(&ui->recovery_new_confirm);
      ui->field_error.clear();
      SyncStatus(ui);
    }
    return true;
  }
  if (linux_code != 60)
    ui->f2_streak = 0;

  if (linux_code == 1) {  // Esc → Back
    if (ui->step == HubOobeStep::Login && ui->recovery_entry) {
      for (auto& s : ui->recovery_share_inputs)
        Scrub(&s);
      Scrub(&ui->recovery_new_pin);
      Scrub(&ui->recovery_new_confirm);
      ui->recovery_entry = false;
      ui->recovery_phase = 0;
      ui->recovery_share_slot = 0;
      SyncStatus(ui);
      return true;
    }
    if (ui->step == HubOobeStep::Recovery) {
      // Prev share only (no abandon after claim).
      if (ui->recovery_view_index > 0) {
        --ui->recovery_view_index;
        ui->recovery_seen_mask |= static_cast<uint8_t>(1u << ui->recovery_view_index);
        return true;
      }
      return true;
    }
    return GoBack(ui, root);
  }
  if (linux_code == 15) {  // Tab — move between password / confirm
    if (ui->step == HubOobeStep::Password) {
      ui->password_focus = ui->password_focus == 0 ? 1 : 0;
      ui->password_first = ui->password_focus == 0;
      ui->field_error.clear();
      return true;
    }
  }

  if (linux_code == 28) {  // Enter
    if (ui->step == HubOobeStep::Language) {
      ui->step = HubOobeStep::Network;
      HubOobeUiRefreshScan(ui, root);
      SyncStatus(ui);
      return true;
    }
    if (ui->step == HubOobeStep::Password && ui->password_confirm_gate > 0) {
      return true;
    }
    // Enter in create field with valid password → jump to confirm (not claim).
    if (ui->step == HubOobeStep::Password && ui->password_focus == 0) {
      const bool ru = ui->lang == "ru";
      const std::string why = PasswordRejectReason(ui->password, ru);
      if (!why.empty()) {
        ui->field_error = why;
        ui->status = why;
        ui->login_shake = 1.0;
        return true;
      }
      ui->password_focus = 1;
      ui->password_first = false;
      ui->password_confirm_gate = 10;
      ui->field_error.clear();
      SyncStatus(ui);
      return true;
    }
    if (ui->step == HubOobeStep::Recovery || ui->step == HubOobeStep::Password ||
        ui->step == HubOobeStep::Login) {
      const HubOobeLayout L = HubOobeMakeLayout(960, ui->step);
      return HubOobeUiClick(ui, root, L.next_x + 1, L.next_y + 1, 960);
    }
  }

  if (linux_code == 14 || linux_code == 111) {
    if (ui->step == HubOobeStep::Password) {
      std::string* f = ui->password_focus == 0 ? &ui->password : &ui->password_confirm;
      if (!f->empty())
        f->pop_back();
      ui->field_error.clear();
      return true;
    }
    if (ui->step == HubOobeStep::Login) {
      if (auto* f = ActiveField(ui)) {
        if (!f->empty())
          f->pop_back();
      }
      ui->login_error = false;
      ui->field_error.clear();
      return true;
    }
  }

  if (ui->step == HubOobeStep::Password) {
    std::string* f = ui->password_focus == 0 ? &ui->password : &ui->password_confirm;
    if (!text.empty() && AppendUtf8Field(f, text, kHubPasswordMax, true)) {
      ui->field_error.clear();
      return true;
    }
    if (AppendKey(f, ui, linux_code, shift))
      return true;
  }
  if (ui->step == HubOobeStep::Login) {
    if (auto* f = ActiveField(ui)) {
      size_t lim = kHubPasswordMax;
      bool ascii = true;
      if (ui->recovery_entry && ui->recovery_phase == 0) {
        lim = 72;
        ascii = false;
      }
      if (!text.empty() && AppendUtf8Field(f, text, lim, ascii)) {
        ui->login_error = false;
        ui->field_error.clear();
        return true;
      }
      if (AppendKey(f, ui, linux_code, shift))
        return true;
    }
  }
  (void)root;
  return false;
}

std::vector<HubOskKey> HubOobeOskKeys(const HubOobeLayout& L, bool shift, bool caps, bool russian) {
  std::vector<HubOskKey> out;
  auto keys = BuildOsk(L, shift, caps, russian);
  out.reserve(keys.size());
  for (const auto& k : keys) {
    HubOskKey r;
    r.x = k.x;
    r.y = k.y;
    r.w = k.w;
    r.h = k.h;
    r.label = k.label;
    r.lit = (k.kind == OskKey::Kind::Shift && shift);
    out.push_back(std::move(r));
  }
  return out;
}

}  // namespace plna::shell
