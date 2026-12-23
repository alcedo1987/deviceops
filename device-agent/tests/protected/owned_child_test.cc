#include "../../src/protected/owned_child.hpp"
#include <iostream>
int main(int argc, char **argv) {
  if (argc != 2) {
    std::cerr << "START_DISABLED_NATIVE_TEST_NEEDS_EXACT_OWNED_APP\n";
    return 2;
  }
  try {
    protected_platform::Child c;
    c.start(argv[1]);
    bool replay = false;
    try {
      c.start(argv[1]);
    } catch (...) {
      replay = true;
    }
    if (!replay)
      return 6;
    if (protected_platform::write_bytes(c.input, "START\n", 6) != 6)
      return 7;
    c.close_input();
    char b[128];
    std::string output;
    for (;;) {
      int n = protected_platform::read_bytes(c.output, b, sizeof b);
      if (n < 0)
        return 8;
      if (n == 0)
        break;
      output.append(b, n);
      if (output.size() > 8192)
        return 9;
    }
    if (!c.wait())
      return 4;
    if (c.wait())
      return 10;
    if (output != "RS4_OWNED_STARTED\n")
      return 3;
    return 0;
  } catch (...) {
    return 5;
  }
}
