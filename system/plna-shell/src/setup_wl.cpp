#include "setup_wl.hpp"

#include <algorithm>
#include <cstring>

#include "plna/harden/owner_pin.hpp"

namespace plna::shell {
namespace {

void Scrub(std::string* s) {
  if (!s || s->empty()) return;
  explicit_bzero(s->data(), s->size());
  s->clear();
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

// Same US-QWERTY scancode map as Hub OOBE / Home lock (no xkbcommon in tree).
bool AppendSetupSecret(std::string* field, uint32_t linux_code, bool shift) {
  if (!field || field->size() >= 32) return false;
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
  } else if (linux_code == 26) {
    ch = shift ? '{' : '[';
  } else if (linux_code == 27) {
    ch = shift ? '}' : ']';
  } else if (linux_code == 39) {
    ch = shift ? ':' : ';';
  } else if (linux_code == 40) {
    ch = shift ? '"' : '\'';
  } else if (linux_code == 41) {
    ch = shift ? '~' : '`';
  } else if (linux_code == 43) {
    ch = shift ? '|' : '\\';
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

bool TryUnlock(SetupUi* ui, const std::string& root) {
  auto r = plna::harden::CheckOwnerPin(root, ui->pin);
  Scrub(&ui->pin);
  if (!r.ok) {
    ui->status = r.error;
    return true;
  }
  ui->unlocked = true;
  ui->step = SetupStep::Menu;
  ui->status = "SYSTEM SETUP — language / theme / light";
  return true;
}

}

void SetupUiOpen(SetupUi* ui, const std::string& root, bool require_pin) {
  if (!ui) return;
  *ui = SetupUi{};
  ui->open = true;
  ui->prefs = LoadUiPrefs(root);
  SyncThemeIndex(ui, root);
  if (require_pin) {
    // Fail closed: gated setup never unlocks without a configured PIN.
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
    // Hub passwords are mixed (letters+symbols); digit pad alone is insufficient.
    ui->status = "Owner password — keyboard (Shift for A-Z / symbols)";
    return;
  }
  ui->need_pin = false;
  ui->unlocked = true;
  ui->step = SetupStep::Menu;
  ui->status = "SYSTEM SETUP — language / theme / light";
}

void SetupUiClose(SetupUi* ui) {
  if (!ui) return;
  Scrub(&ui->pin);
  ui->open = false;
  ui->step = SetupStep::Done;
}

bool SetupUiClick(SetupUi* ui, const std::string& root, double x, double y) {
  if (!ui || !ui->open) return false;

  if (ui->step == SetupStep::Pin) {
    // Digits pad still works for numeric PINs; Hub passwords use keyboard.
    for (int row = 0; row < 4; ++row) {
      for (int col = 0; col < 3; ++col) {
        const double bx = 72 + col * 70;
        const double by = 280 + row * 50;  // match painted pad (below password field)
        if (x < bx || x > bx + 60 || y < by || y > by + 40) continue;
        const int idx = row * 3 + col;
        if (idx < 9) {
          if (ui->pin.size() < 32) ui->pin += static_cast<char>('1' + idx);
          return true;
        }
        if (idx == 9) {
          Scrub(&ui->pin);
          return true;
        }
        if (idx == 10) {
          if (ui->pin.size() < 32) ui->pin += '0';
          return true;
        }
        if (idx == 11) {
          return TryUnlock(ui, root);
        }
      }
    }
    return false;
  }

  if (ui->step != SetupStep::Menu || !ui->unlocked) return false;

  // EN / RU
  if (y >= 200 && y <= 244) {
    if (x >= 72 && x <= 192) {
      ui->prefs.lang = "en";
      ui->status = "Language: EN";
      return true;
    }
    if (x >= 220 && x <= 340) {
      ui->prefs.lang = "ru";
      ui->status = "Language: RU";
      return true;
    }
  }
  // Theme prev / next
  if (y >= 270 && y <= 314) {
    auto ids = ListThemeIds(root);
    if (ids.empty()) return false;
    if (x >= 72 && x <= 160) {
      ui->theme_index =
          (ui->theme_index - 1 + static_cast<int>(ids.size())) %
          static_cast<int>(ids.size());
      ui->prefs.theme = ids[static_cast<size_t>(ui->theme_index)];
      ui->status = "Theme: " + ui->prefs.theme;
      return true;
    }
    if (x >= 180 && x <= 400) {
      ui->theme_index =
          (ui->theme_index + 1) % static_cast<int>(ids.size());
      ui->prefs.theme = ids[static_cast<size_t>(ui->theme_index)];
      ui->status = "Theme: " + ui->prefs.theme;
      return true;
    }
  }
  // Brightness − / +
  if (y >= 340 && y <= 384) {
    if (x >= 72 && x <= 160) {
      ui->prefs.brightness = std::max(20, ui->prefs.brightness - 10);
      ui->status = "Brightness: " + std::to_string(ui->prefs.brightness);
      return true;
    }
    if (x >= 180 && x <= 268) {
      ui->prefs.brightness = std::min(100, ui->prefs.brightness + 10);
      ui->status = "Brightness: " + std::to_string(ui->prefs.brightness);
      return true;
    }
  }
  // SAVE
  if (y >= 420 && y <= 468 && x >= 72 && x <= 220) {
    std::string err;
    if (!SaveUiPrefs(root, ui->prefs, &err)) {
      ui->status = err;
      return true;
    }
    ui->status = "Saved — F2 to close";
    return true;
  }
  // EXIT
  if (y >= 420 && y <= 468 && x >= 240 && x <= 360) {
    SetupUiClose(ui);
    return true;
  }
  return false;
}

bool SetupUiKey(SetupUi* ui, const std::string& root, uint32_t linux_code,
                bool shift) {
  if (!ui || !ui->open) return false;
  // KEY_ESC=1, KEY_ENTER=28, KEY_F2=60
  if (linux_code == 1) {
    SetupUiClose(ui);
    return true;
  }
  if (ui->step == SetupStep::Pin) {
    if (linux_code == 14) {
      if (!ui->pin.empty()) ui->pin.pop_back();
      return true;
    }
    if (linux_code == 28) {
      return TryUnlock(ui, root);
    }
    if (AppendSetupSecret(&ui->pin, linux_code, shift)) return true;
  }
  if (ui->step == SetupStep::Menu && linux_code == 28) {
    std::string err;
    if (!SaveUiPrefs(root, ui->prefs, &err)) {
      ui->status = err;
      return true;
    }
    ui->status = "Saved";
    return true;
  }
  (void)root;
  return false;
}

}
