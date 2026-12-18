#pragma once
#include "policy/config.hpp"
namespace rc {
int serve(Config config, int control);
int controlSocket(bool server);
} // namespace rc
