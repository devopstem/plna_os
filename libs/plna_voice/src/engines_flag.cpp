#include "plna/voice/engines.hpp"

namespace plna::voice {

bool VoiceEnginesLinked() {
#if defined(PLNA_WITH_VOICE_ENGINES)
  return true;
#else
  return false;
#endif
}

}  // namespace plna::voice
